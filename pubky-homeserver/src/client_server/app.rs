use super::AppState;

use crate::{
    app_context::{AppContext, AppContextBuildError},
    shared::{drain_listener, reject_allow},
    ClientIdentityToml,
};
use anyhow::Result;
use futures_util::TryFutureExt;

use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use axum::{
    http::{header::RETRY_AFTER, HeaderName, Method},
    middleware as axum_middleware,
    routing::{any, get},
    Extension, Router,
};
use axum_server::{
    tls_rustls::{RustlsAcceptor, RustlsConfig},
    Handle,
};
use pubky_common::auth::grant_session_responses::{
    GRANT_LIST_CURSOR_HEADER, GRANT_LIST_LIMIT_HEADER,
};
use std::{net::SocketAddr, sync::Arc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower_cookies::CookieManagerLayer;
use tower_http::cors::CorsLayer;

use super::auth::{self, AuthenticationLayer};
use super::cache_policy;
use super::client_identity::{
    with_http_header_identity, ClientIdentityAcceptor, DirectClientIdentity,
};
use super::middleware::{
    rate_limiter::{BandwidthQuotaLimitLayer, RequestRateLimitLayer},
    request_tenant::RequestTenant,
    trace::with_trace_layer,
    unread_body::with_unread_body_discarded,
    upload_idle_timeout,
};
use super::routes::{
    account, batch_read, dav, events, info, root, signup_tokens, tenants, website,
};
use crate::shared::webdav::endpoint as dav_endpoint;

// Starts after client identification and any TLS handshake, and ends at request dispatch.
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors that can occur when building a `HomeserverCore`.
#[derive(Debug, thiserror::Error)]
pub enum ClientServerBuildError {
    /// Failed to run the ICANN web server.
    #[error("ICANN web server error: {0}")]
    IcannWebServer(anyhow::Error),
    /// Failed to run the Pubky TLS web server.
    #[error("Pubky TLS web server error: {0}")]
    PubkyTlsServer(anyhow::Error),
    /// Failed to build the AppContext.
    #[error("Failed to build AppContext: {0}")]
    AppContext(#[from] AppContextBuildError),
    /// Failed to build request-count rate limit layer.
    #[error("Request-count rate limit configuration error: {0}")]
    RequestRateLimits(String),
    /// Invalid HTTP client identity header name.
    #[error("{listener} client identity header configuration error: {source}")]
    ClientIdentityHeader {
        /// Listener with an invalid HTTP header name.
        listener: &'static str,
        /// Invalid configured header name.
        #[source]
        source: axum::http::header::InvalidHeaderName,
    },
    /// Invalid client identity configuration for a listener.
    #[error("{listener} client identity configuration error: {source}")]
    ClientIdentityConfig {
        /// Listener with invalid client identity settings.
        listener: &'static str,
        /// Invalid trusted proxy or PROXY protocol configuration.
        #[source]
        source: tcp_client_addr::ConfigError,
    },
}
/// A Pubky homeserver with ICANN HTTP and Pubky TLS servers.
pub struct ClientServer {
    /// Keep context alive.
    context: Arc<AppContext>,

    pub(crate) icann_http_handle: Handle<SocketAddr>,
    pub(crate) icann_http_socket: SocketAddr,
    icann_http_task: JoinHandle<()>,

    pub(crate) pubky_tls_handle: Handle<SocketAddr>,
    pub(crate) pubky_tls_socket: SocketAddr,
    pubky_tls_task: JoinHandle<()>,

    /// Ends long-lived requests, such as waiting inbox fetches, on shutdown.
    requests_shutdown: CancellationToken,
}

impl ClientServer {
    /// Run the homeserver with configurations from a data directory.
    pub async fn start_with_persistent_data_dir_path(
        dir_path: PathBuf,
    ) -> Result<Self, ClientServerBuildError> {
        let context = AppContext::from_persistent_dir(dir_path).await?;
        Self::start(Arc::new(context)).await
    }

    /// Start homeserver services with the given application context.
    pub async fn start(
        context: Arc<AppContext>,
    ) -> std::result::Result<Self, ClientServerBuildError> {
        // Validate both listeners before binding either socket.
        let drive = &context.config_toml.drive;
        let state = AppState::new(Arc::clone(&context));
        let requests_shutdown = state.shutdown.clone();
        let router = super::create_app(state)?;
        let (icann_router, icann_identity_acceptor) =
            configure_client_identity(router.clone(), &drive.icann_client_identity, "ICANN HTTP")?;
        let (pubky_router, pubky_identity_acceptor) =
            configure_client_identity(router, &drive.pubky_client_identity, "Pubky TLS")?;

        let (icann_http_handle, icann_http_socket, icann_http_task) =
            Self::start_icann_http_server(&context, icann_router, icann_identity_acceptor)
                .await
                .map_err(ClientServerBuildError::IcannWebServer)?;
        let (pubky_tls_handle, pubky_tls_socket, pubky_tls_task) =
            Self::start_pubky_tls_server(&context, pubky_router, pubky_identity_acceptor)
                .await
                .map_err(ClientServerBuildError::PubkyTlsServer)?;

        Ok(Self {
            context,
            icann_http_handle,
            icann_http_socket,
            icann_http_task,
            pubky_tls_handle,
            pubky_tls_socket,
            pubky_tls_task,
            requests_shutdown,
        })
    }

    /// The router `start` serves, for tests that call it in process.
    #[cfg(test)]
    pub(crate) fn create_router(
        context: Arc<AppContext>,
    ) -> std::result::Result<Router, ClientServerBuildError> {
        let state = AppState::new(context);
        super::create_app(state)
    }

    /// Start the ICANN HTTP server
    async fn start_icann_http_server(
        context: &AppContext,
        router: Router,
        identity_acceptor: ClientIdentityAcceptor,
    ) -> Result<(Handle<SocketAddr>, SocketAddr, JoinHandle<()>)> {
        // Icann http server
        let http_listener = TcpListener::bind(context.config_toml.drive.icann_listen_socket)?;
        let http_socket = http_listener.local_addr()?;
        let http_handle = Handle::new();
        let server = axum_server::from_tcp(http_listener)?;
        let http_task = tokio::spawn(
            server
                .first_request_timeout(FIRST_REQUEST_TIMEOUT)
                .acceptor(identity_acceptor)
                .handle(http_handle.clone())
                .serve(router.into_make_service())
                .unwrap_or_else(|error| {
                    tracing::error!(?error, "Homeserver icann http server error");
                    println!("Homeserver icann http server error: {:?}", error);
                }),
        );

        Ok((http_handle, http_socket, http_task))
    }

    /// Start the Pubky TLS server
    async fn start_pubky_tls_server(
        context: &AppContext,
        router: Router,
        identity_acceptor: ClientIdentityAcceptor,
    ) -> Result<(Handle<SocketAddr>, SocketAddr, JoinHandle<()>)> {
        // Pubky tls server
        let https_listener = TcpListener::bind(context.config_toml.drive.pubky_listen_socket)?;
        let https_socket = https_listener.local_addr()?;
        let https_handle = Handle::new();
        let server = axum_server::from_tcp(https_listener)?;
        let tls_config =
            RustlsConfig::from_config(Arc::new(context.keypair.to_rpk_rustls_server_config()));
        let acceptor = pubky_tls_acceptor(tls_config, identity_acceptor);
        let https_task = tokio::spawn(
            server
                .first_request_timeout(FIRST_REQUEST_TIMEOUT)
                .acceptor(acceptor)
                .handle(https_handle.clone())
                .serve(router.into_make_service())
                .unwrap_or_else(|error| {
                    tracing::error!(?error, "Homeserver pubky tls server error");
                    println!("Homeserver pubky tls server error: {:?}", error);
                }),
        );

        Ok((https_handle, https_socket, https_task))
    }
    /// Get the URL of the icann http server.
    pub fn icann_http_url_string(&self) -> String {
        format!("http://{}", self.icann_http_socket)
    }

    /// Get the URL of the pubky tls server with the Pubky DNS name.
    pub fn pubky_tls_dns_url_string(&self) -> String {
        format!("https://{}", self.context.keypair.public_key().z32())
    }

    /// Get the URL of the pubky tls server with the Pubky IP address.
    pub fn pubky_tls_ip_url_ring(&self) -> String {
        format!("https://{}", self.pubky_tls_socket)
    }

    /// Shutdown the http and tls servers.
    pub fn shutdown(&self) {
        // Waiting inbox fetches would otherwise hold the graceful shutdown for
        // up to 25 seconds, past its 5-second limit.
        self.requests_shutdown.cancel();
        self.icann_http_handle
            .graceful_shutdown(Some(Duration::from_secs(5)));
        self.pubky_tls_handle
            .graceful_shutdown(Some(Duration::from_secs(5)));
    }

    /// Stop accepting connections on both listeners and wait until the
    /// requests in flight have finished, for at most `grace`.
    ///
    /// Unlike [`shutdown`](Self::shutdown), this returns only once both
    /// listeners have stopped.
    pub(crate) async fn drain(mut self, grace: Duration) {
        // Waiting inbox fetches return at once, so they don't hold the drain
        // for as long as they would have waited.
        self.requests_shutdown.cancel();
        tokio::join!(
            drain_listener(&self.icann_http_handle, &mut self.icann_http_task, grace),
            drain_listener(&self.pubky_tls_handle, &mut self.pubky_tls_task, grace),
        );
    }
}

/// Configure connection and request identity together before binding a listener.
fn configure_client_identity(
    router: Router,
    config: &ClientIdentityToml,
    listener: &'static str,
) -> Result<(Router, ClientIdentityAcceptor), ClientServerBuildError> {
    let acceptor = ClientIdentityAcceptor::from_config(config)
        .map_err(|source| ClientServerBuildError::ClientIdentityConfig { listener, source })?;
    let router = match config {
        ClientIdentityToml::HttpHeader { header, .. } => with_http_header_identity(router, header)
            .map_err(|source| ClientServerBuildError::ClientIdentityHeader { listener, source })?,
        ClientIdentityToml::Direct {} => {
            // A proxy on another host or container isn't a loopback client, so
            // the warning at the first rate-limited request can't catch it. Not
            // a warning, because `direct` is right for an exposed listener.
            tracing::info!(
                listener,
                "Listener uses the TCP peer address as the client address (`direct`). Behind a \
                 reverse proxy, all visitors share one per-IP rate limit: set \
                 `drive.icann_client_identity` or `drive.pubky_client_identity` for this \
                 listener (see docs/DEPLOY.md, \"Client addresses and rate limits\")."
            );
            router.layer(Extension(DirectClientIdentity::new(listener)))
        }
        ClientIdentityToml::ProxyProtocol { .. } => router,
    };
    Ok((router, acceptor))
}

fn pubky_tls_acceptor(
    tls_config: RustlsConfig,
    identity_acceptor: ClientIdentityAcceptor,
) -> RustlsAcceptor<ClientIdentityAcceptor> {
    // Check trusted peers and read any PROXY preface before the TLS handshake.
    RustlsAcceptor::new(tls_config).acceptor(identity_acceptor)
}

impl Drop for ClientServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// A new top-level GET route also needs its first path segment in
/// `website::API_SEGMENTS`, or website Hosts serve a site page instead.
fn base() -> Router<AppState> {
    Router::new()
        .route("/", get(root::handler))
        .route(
            "/account",
            get(account::get)
                .head(reject_allow([Method::GET]))
                .fallback(reject_allow([Method::GET])),
        )
        .route(
            "/signup_tokens/{token}",
            get(signup_tokens::get)
                .head(reject_allow([Method::GET]))
                .fallback(reject_allow([Method::GET])),
        )
        .route(
            "/storage",
            // QUERY is not in axum's method filter set.
            any(batch_read::dispatch),
        )
        // Events
        .route("/events/", get(events::feed))
        .route(
            "/events-stream",
            get(events::feed_stream)
                .head(reject_allow([Method::GET]))
                .fallback(reject_allow([Method::GET]))
                .layer(axum_middleware::from_fn(cache_policy::sse_cache_policy)),
        )

    // TODO: add size limit
    // TODO: revisit if we enable streaming big payloads
    // TODO: maybe add to a separate router (drive router?).
}

pub fn create_app(state: AppState) -> std::result::Result<Router, ClientServerBuildError> {
    let auth_state = state.auth_state.clone();
    let auth_state_for_inbox = state.auth_state.clone();
    let cors_headers = state.context.config_toml.drive.cors_headers;
    let request_rate_limit_layer = RequestRateLimitLayer::from_path_limits(
        state.context.config_toml.drive.rate_limits.clone(),
    )
    .map_err(ClientServerBuildError::RequestRateLimits)?;

    let middleware = ServiceBuilder::new()
        // Request order matters: auth needs CookieManager, and bandwidth limits
        // need AuthSession from authentication. RequestTenant runs outside this
        // stack so tracing and all of these layers see the resolved target.
        .layer(CookieManagerLayer::new())
        .layer(request_rate_limit_layer)
        .layer(AuthenticationLayer::new(auth_state.clone()))
        // Time only reads from the client, before the bandwidth limiter delays delivery.
        .map_request(upload_idle_timeout::apply)
        .layer(BandwidthQuotaLimitLayer::from_context(&state.context))
        // Last, so website requests marked by `website::resolve` pass every layer
        // above. Inert for other requests.
        .layer(axum_middleware::from_fn_with_state(
            state.clone(),
            website::serve,
        ));

    let inbox = state
        .context
        .inbox
        .as_ref()
        .map(|inbox| inbox.routers(auth_state_for_inbox, state.shutdown.clone()));
    let (inbox_send, inbox_recipient) = match inbox {
        Some(routers) => (routers.send, routers.recipient),
        None => (Router::new(), Router::new()),
    };

    let app = base()
        .merge(tenants::router(state.context.metrics.clone()))
        .with_state(state.clone())
        .merge(auth::base_router(auth_state.clone()))
        .merge(auth::tenant_router(auth_state))
        // Recipients fetch and acknowledge with a grant session, like any
        // other request of a signed-in user.
        .merge(inbox_recipient)
        .layer(middleware.clone())
        // Keep feature discovery independent of authentication and database-backed quotas.
        .route("/info", get(info::get).with_state(state.clone()))
        // A send authenticates itself with a signed proof, not a grant
        // bearer, and the inbox applies its own limits to it.
        .merge(inbox_send);

    // Resolve the target before tracing and authentication. Valid `/storage/...`
    // requests are therefore logged using their Pubky URL, and website requests
    // using their site file's (`website::resolve` replaces the tenant).
    let app = with_trace_layer(app)
        .layer(axum_middleware::from_fn_with_state(
            state.clone(),
            website::resolve,
        ))
        .layer(axum_middleware::from_fn(RequestTenant::resolve));

    // Keep CORS outermost so tenant-resolution errors are usable by browsers.
    // When a reverse proxy handles CORS the layer is dropped, which also drops
    // it on the Pubky TLS listener that browsers can't reach directly.
    let app = if cors_headers {
        app.layer(cors_layer())
    } else {
        app
    };

    if !state.context.config_toml.drive.webdav {
        // Outermost, as below.
        return Ok(with_unread_body_discarded(app));
    }

    // WebDAV brings its own CORS and is merged beside the CORS-wrapped routes,
    // not under them — see `dav_endpoint::with_cors`. It is anonymous, but it
    // runs behind the REST routes' middleware so the configured request and
    // bandwidth limits apply to it. Request-count limits match the storage
    // path and their limiters are shared with REST, so a limit on `/pub/a`
    // covers both routes. Bandwidth buckets are per route, so a client's read
    // allowance on `/dav` is counted separately from its allowance on
    // `/storage`.
    let dav = dav::router(state).layer(middleware);
    // As above: resolve the target before tracing and rate limiting, and keep
    // CORS outermost, or leave it to the reverse proxy.
    let dav_app = with_trace_layer(dav).layer(axum_middleware::from_fn(RequestTenant::resolve_dav));
    let dav_app = if cors_headers {
        dav_endpoint::with_cors(dav_app, dav::ACCESS)
    } else {
        dav_app
    };

    // Outermost, so it also sees the responses of the layers above, such as a
    // rate limit's.
    Ok(with_unread_body_discarded(app.merge(dav_app)))
}

/// Allows browser apps on every origin to call the homeserver.
///
/// Credentials are allowed only for deprecated cookie sessions and browser
/// apps on SDK 0.16 and earlier. Browsers ignore `*` in
/// `Access-Control-Expose-Headers` when credentials are allowed, so the
/// headers are named. Once cookie sessions are removed, drop the credentials
/// and expose `*` instead.
///
/// `docs/deploy/cors.md` repeats these headers for reverse proxies that
/// handle CORS. Update it when they change.
fn cors_layer() -> CorsLayer {
    CorsLayer::very_permissive().expose_headers([
        RETRY_AFTER,
        HeaderName::from_static(GRANT_LIST_CURSOR_HEADER),
        HeaderName::from_static(GRANT_LIST_LIMIT_HEADER),
        // Browsers must be able to read a granted lock.
        HeaderName::from_static("lock-token"),
        HeaderName::from_static("timeout"),
    ])
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    use axum::{
        http::{header, Method, StatusCode},
        routing::get,
        Router,
    };
    use axum_server::accept::Accept;
    use axum_test::TestServer;
    use pubky_common::{auth::AuthToken, capabilities::Capability, crypto::Keypair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::task::JoinHandle;
    use tokio_rustls::{
        rustls::{
            self,
            client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            pki_types::{CertificateDer, ServerName, UnixTime},
            DigitallySignedStruct, SignatureScheme,
        },
        TlsConnector,
    };

    use crate::client_server::middleware::rate_limiter::RequestRateLimitLayer;
    use crate::client_server::test_utils::signup_cookie;
    use crate::ClientIdentityToml;
    use crate::{
        app_context::AppContext,
        client_server::ClientServer,
        data_directory::ConfigToml,
        shared::quota::{GlobPattern, HttpMethod, LimitKeyType, PathLimit},
    };

    use super::{
        configure_client_identity, pubky_tls_acceptor, ClientIdentityAcceptor,
        DirectClientIdentity, RustlsConfig, FIRST_REQUEST_TIMEOUT,
    };
    use crate::client_server::client_identity::HeaderClientIp;
    use axum::Extension;

    // Certificate verification is outside this test's scope. Raw public keys
    // must still be negotiated for the Pubky TLS handshake to succeed.
    #[derive(Debug)]
    struct AcceptAnyRawPublicKeyVerifier;

    impl ServerCertVerifier for AcceptAnyRawPublicKeyVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    fn test_tls_connector() -> TlsConnector {
        let config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyRawPublicKeyVerifier))
        .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn client_listeners_close_connections_without_a_first_request() {
        let server = ClientServer::start(AppContext::test().await).await.unwrap();
        let mut http = TcpStream::connect(server.icann_http_socket).await.unwrap();
        let tcp = TcpStream::connect(server.pubky_tls_socket).await.unwrap();
        let tls = test_tls_connector()
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();

        // Observe the socket close even if TLS sends session tickets first.
        let (mut tls_socket, _) = tls.into_inner();
        let deadline = FIRST_REQUEST_TIMEOUT + Duration::from_secs(5);
        tokio::time::timeout(deadline, async {
            http.read_to_end(&mut Vec::new()).await.unwrap();
            tls_socket.read_to_end(&mut Vec::new()).await.unwrap();
        })
        .await
        .expect("both listeners should close an idle connection");
    }

    /// Sign `user` up over the HTTP listener at `socket` and return the
    /// session cookie as a `Cookie` header value.
    async fn signup_cookie_over_http(socket: SocketAddr, user: &Keypair) -> String {
        let response = reqwest::Client::new()
            .post(format!("http://{socket}/signup"))
            .header("pubky-host", user.public_key().z32())
            .body(AuthToken::sign(user, vec![Capability::root()]).serialize())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let set_cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        let (cookie, _attributes) = set_cookie.split_once(';').unwrap();
        cookie.to_string()
    }

    const UPLOAD_BODY: &[u8] = b"hello";

    /// Start a `PUT` of [`UPLOAD_BODY`] by a new user at `socket` without
    /// sending the body, and return the connection once the upload is in flight.
    async fn start_upload(socket: SocketAddr) -> TcpStream {
        let user = Keypair::random();
        let cookie = signup_cookie_over_http(socket, &user).await;

        let mut upload = TcpStream::connect(socket).await.unwrap();
        let head = format!(
            "PUT /pub/file.txt HTTP/1.1\r\n\
             pubky-host: {}\r\n\
             cookie: {cookie}\r\n\
             content-length: {}\r\n\
             expect: 100-continue\r\n\r\n",
            user.public_key().z32(),
            UPLOAD_BODY.len(),
        );
        upload.write_all(head.as_bytes()).await.unwrap();

        // The server answers `100 Continue` when the handler first reads the
        // body, which is when the upload is in flight.
        let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
        let mut interim = [0; 25];
        upload.read_exact(&mut interim).await.unwrap();
        assert_eq!(&interim, expected);
        upload
    }

    async fn wait_until_connections_are_refused(socket: SocketAddr) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while TcpStream::connect(socket).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the listener should stop accepting connections");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn graceful_shutdown_refuses_connections_and_waits_for_an_upload_in_flight() {
        let server = ClientServer::start(AppContext::test().await).await.unwrap();
        let socket = server.icann_http_socket;
        let mut upload = start_upload(socket).await;

        let shutdown = tokio::spawn(server.drain(Duration::from_secs(30)));
        wait_until_connections_are_refused(socket).await;
        assert!(!shutdown.is_finished(), "shutdown must wait for the upload");

        upload.write_all(UPLOAD_BODY).await.unwrap();
        let mut response = String::new();
        upload.read_to_string(&mut response).await.unwrap();
        assert!(
            response.starts_with("HTTP/1.1 201 "),
            "the upload should succeed: {response}"
        );
        tokio::time::timeout(Duration::from_secs(5), shutdown)
            .await
            .expect("shutdown should end once the upload has finished")
            .unwrap();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn graceful_shutdown_closes_an_upload_still_in_flight_after_the_grace_period() {
        let server = ClientServer::start(AppContext::test().await).await.unwrap();
        let socket = server.icann_http_socket;
        let mut upload = start_upload(socket).await;

        let grace = Duration::from_millis(100);
        tokio::time::timeout(Duration::from_secs(5), server.drain(grace))
            .await
            .expect("shutdown should end with the grace period");

        // The connection closes without a response. How it closes, cleanly
        // or with a reset, is up to the operating system.
        let mut response = Vec::new();
        let _closed =
            tokio::time::timeout(Duration::from_secs(5), upload.read_to_end(&mut response))
                .await
                .expect("the connection should close");
        assert!(response.is_empty());
    }

    /// Send `request` on `connection`, read the whole response and return its
    /// lower-cased head.
    async fn exchange(connection: &mut TcpStream, request: &[u8]) -> String {
        connection.write_all(request).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(connection.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap().to_lowercase();
        let body_length = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("content-length: "))
            .map_or(0, |length| length.parse().unwrap());
        connection
            .read_exact(&mut vec![0; body_length])
            .await
            .unwrap();
        head
    }

    /// The head of a `PUT` to `path` without a session, whose body is framed
    /// by the header lines in `framing`.
    fn sessionless_put(path: &str, host: &str, framing: &str) -> Vec<u8> {
        format!("PUT {path} HTTP/1.1\r\nhost: localhost\r\npubky-host: {host}\r\n{framing}\r\n\r\n")
            .into_bytes()
    }

    const REFUSED_UPLOAD_LENGTH: usize = 4 * 1024 * 1024;

    /// A whole `PUT` of [`REFUSED_UPLOAD_LENGTH`] bytes to `path` without a session.
    fn sessionless_upload(path: &str, host: &str) -> Vec<u8> {
        let framing = format!("content-length: {REFUSED_UPLOAD_LENGTH}");
        let mut upload = sessionless_put(path, host, &framing);
        upload.resize(upload.len() + REFUSED_UPLOAD_LENGTH, 0);
        upload
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn upload_refused_unread_is_answered_and_keeps_the_connection() {
        let server = ClientServer::start(AppContext::test().await).await.unwrap();
        let host = Keypair::random().public_key().z32();
        let upload = sessionless_upload("/pub/file.txt", &host);
        let (first_half, second_half) = upload.split_at(upload.len() / 2);
        let mut connection = TcpStream::connect(server.icann_http_socket).await.unwrap();

        // The answer comes while the upload is still under way.
        let head = exchange(&mut connection, first_half).await;
        assert!(head.starts_with("http/1.1 401 "), "{head}");
        assert!(!head.contains("\r\nconnection:"), "{head}");
        connection.write_all(second_half).await.unwrap();
        // The connection still works once the upload has been sent.
        let head = exchange(&mut connection, &upload).await;
        assert!(head.starts_with("http/1.1 401 "), "{head}");
        assert!(!head.contains("\r\nconnection:"), "{head}");
    }

    /// The WebDAV routes are merged in separately from the others.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn upload_refused_by_webdav_is_answered() {
        let context = AppContext::test_with_config(|c| c.drive.webdav = true).await;
        let server = ClientServer::start(context).await.unwrap();
        let host = Keypair::random().public_key().z32();
        let upload = sessionless_upload(&format!("/dav/{host}/pub/file.txt"), &host);
        let mut connection = TcpStream::connect(server.icann_http_socket).await.unwrap();

        // The read-only share refuses every upload, and dav-server closes the
        // connection after a refusal itself.
        let head = exchange(&mut connection, &upload).await;
        assert!(head.starts_with("http/1.1 405 "), "{head}");
        assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn upload_refused_unread_and_not_sure_to_be_discarded_closes_the_connection() {
        let server = ClientServer::start(AppContext::test().await).await.unwrap();
        let socket = server.icann_http_socket;
        let host = Keypair::random().public_key().z32();
        let put = |framing| sessionless_put("/pub/file.txt", &host, framing);

        // Too large to discard whole. The client hasn't sent it yet.
        let too_large = put("content-length: 17825792");
        // Reading this body would ask the client to send it.
        let awaits_continue = put("content-length: 5\r\nexpect: 100-continue");
        // Of unknown length, so it may turn out too large to discard whole.
        let mut chunked = put("transfer-encoding: chunked");
        chunked.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n");

        for request in [too_large, awaits_continue, chunked] {
            let mut connection = TcpStream::connect(socket).await.unwrap();
            let head = exchange(&mut connection, &request).await;
            assert!(head.starts_with("http/1.1 401 "), "{head}");
            assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn stored_upload_and_bodyless_request_keep_the_connection() {
        let server = ClientServer::start(AppContext::test().await).await.unwrap();
        let socket = server.icann_http_socket;
        let user = Keypair::random();
        let cookie = signup_cookie_over_http(socket, &user).await;
        let host = user.public_key().z32();
        let mut connection = TcpStream::connect(socket).await.unwrap();

        let stored = format!(
            "PUT /pub/file.txt HTTP/1.1\r\npubky-host: {host}\r\ncookie: {cookie}\r\n\
             content-length: 5\r\n\r\nhello"
        );
        let head = exchange(&mut connection, stored.as_bytes()).await;
        assert!(head.starts_with("http/1.1 201 "), "{head}");
        assert!(!head.contains("\r\nconnection:"), "{head}");

        let bodyless = format!("GET /pub/file.txt HTTP/1.1\r\npubky-host: {host}\r\n\r\n");
        let head = exchange(&mut connection, bodyless.as_bytes()).await;
        assert!(head.starts_with("http/1.1 200 "), "{head}");
        assert!(!head.contains("\r\nconnection:"), "{head}");
    }

    async fn proxied_tls_status(
        connector: &TlsConnector,
        socket: SocketAddr,
        source_ip: &str,
    ) -> StatusCode {
        let mut stream = tokio::net::TcpStream::connect(socket).await.unwrap();
        let preface = format!(
            "PROXY TCP4 {source_ip} 127.0.0.1 12345 {}\r\n",
            socket.port()
        );
        stream.write_all(preface.as_bytes()).await.unwrap();

        let server_name = ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(server_name, stream).await.unwrap();
        tls.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut status_line = [0; 12];
        tls.read_exact(&mut status_line).await.unwrap();
        assert_eq!(&status_line[..9], b"HTTP/1.0 ");
        StatusCode::from_bytes(&status_line[9..]).unwrap()
    }

    #[tokio::test]
    async fn http_header_rejects_untrusted_peer_before_tls_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let keypair = Keypair::random();
        let tls_config = RustlsConfig::from_config(Arc::new(keypair.to_rpk_rustls_server_config()));
        let identity_acceptor =
            ClientIdentityAcceptor::from_config(&ClientIdentityToml::HttpHeader {
                header: "X-Real-IP".into(),
                trusted_proxies: vec!["192.0.2.0/24".parse().unwrap()],
            })
            .unwrap();
        let acceptor = pubky_tls_acceptor(tls_config, identity_acceptor);
        // No TLS ClientHello: rejection must happen before the handshake waits.
        let result = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream, ()))
            .await
            .expect("peer rejection must not wait for TLS");
        let error = match result {
            Ok(_) => panic!("untrusted peer was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    fn start_proxy_tls_rate_limited_server() -> (SocketAddr, JoinHandle<()>) {
        let router = Router::new()
            .route("/", get(|| async { "Pubky Homeserver" }))
            .layer(
                RequestRateLimitLayer::from_path_limits(vec![PathLimit {
                    path: GlobPattern::new("/"),
                    method: HttpMethod(Method::GET),
                    quota: "1r/m".parse().unwrap(),
                    key: LimitKeyType::Ip,
                    burst: None,
                    whitelist: Vec::new(),
                }])
                .unwrap(),
            );
        let listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let socket = listener.local_addr().unwrap();
        let keypair = Keypair::random();
        let tls_config = RustlsConfig::from_config(Arc::new(keypair.to_rpk_rustls_server_config()));
        let config = ClientIdentityToml::ProxyProtocol {
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        };
        let acceptor = pubky_tls_acceptor(
            tls_config,
            ClientIdentityAcceptor::from_config(&config).unwrap(),
        );
        let server = axum_server::from_tcp(listener).unwrap();
        let server_task = tokio::spawn(async move {
            server
                .acceptor(acceptor)
                .serve(router.into_make_service())
                .await
                .unwrap();
        });

        (socket, server_task)
    }

    #[tokio::test]
    async fn pubky_tls_proxy_preface_sets_ip_rate_limit_key() {
        let (socket, server_task) = start_proxy_tls_rate_limited_server();
        let connector = test_tls_connector();

        let first = proxied_tls_status(&connector, socket, "198.51.100.1").await;
        let second = proxied_tls_status(&connector, socket, "198.51.100.1").await;
        let third = proxied_tls_status(&connector, socket, "198.51.100.2").await;

        assert_eq!(first, StatusCode::OK);
        assert_eq!(second, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(third, StatusCode::OK);
        server_task.abort();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn get_only_routes_reject_unsupported_methods() {
        let context = AppContext::test().await;
        let router = ClientServer::create_router(context).unwrap();
        let server = TestServer::new(router);

        for path in ["/signup_tokens/invalid", "/events-stream", "/account"] {
            for method in [Method::HEAD, Method::DELETE] {
                let response = server
                    .method(method, path)
                    .add_header("host", "localhost")
                    .await;

                response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
                assert_eq!(response.headers()[header::ALLOW], "GET");
                assert!(response.as_bytes().is_empty());
            }
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn middleware_dependencies_support_cookie_auth_and_user_rate_limits() {
        let context = AppContext::test_with_config(|c| {
            c.drive.rate_limits = vec![PathLimit {
                path: GlobPattern::new("/session"),
                method: HttpMethod(Method::GET),
                quota: "1r/m".parse().unwrap(),
                key: LimitKeyType::User,
                burst: None,
                whitelist: Vec::new(),
            }];
        })
        .await;
        let router = ClientServer::create_router(Arc::clone(&context)).unwrap();
        let server = TestServer::new(router);
        let user = Keypair::random();

        let cookie = signup_cookie(&server, &user, vec![Capability::root()]).await;

        server
            .get("/session")
            .add_header("host", user.public_key().z32())
            .add_header(header::COOKIE, cookie.clone())
            .expect_success()
            .await;

        let response = server
            .get("/session")
            .add_header("host", user.public_key().z32())
            .add_header(header::COOKIE, cookie)
            .add_header(header::ORIGIN, "https://app.example") // Add Origin, to turns this into a CORS request
            .await;

        response.assert_status(StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key(header::RETRY_AFTER));

        // Retry-After is not CORS-safelisted, so browsers need it explicitly exposed.
        // Browsers also read grant cursors and the lifetime of a granted lock.
        response.assert_header(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            "retry-after,pubky-next-cursor,pubky-page-limit,lock-token,timeout",
        );
    }

    /// A server with the built-in rate limits, the one on all requests set to
    /// `catch_all_quota`, whose requests all come from one remote address.
    async fn server_with_built_in_rate_limits(catch_all_quota: &str) -> TestServer {
        let catch_all = format!(
            "[[drive.rate_limits]]\npath = \"/**\"\nmethod = \"*\"\nquota = \"{catch_all_quota}\"\nkey = \"ip\""
        );
        let rate_limits = ConfigToml::from_str_with_defaults(&catch_all)
            .unwrap()
            .drive
            .rate_limits;
        let context = AppContext::test_with_config(|c| c.drive.rate_limits = rate_limits).await;
        let client_ip = HeaderClientIp("203.0.113.1".parse().unwrap());
        let router = ClientServer::create_router(context)
            .unwrap()
            .layer(Extension(client_ip));
        TestServer::new(router)
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn built_in_rate_limits_cover_account_creation_and_sign_in() {
        let server = server_with_built_in_rate_limits("100000r/m").await;

        for (path, quota) in [
            ("/signup", 10),
            ("/auth/grant/signup", 10),
            ("/session", 20),
            ("/auth/grant/session", 20),
            ("/auth/grant/reconnect", 20),
        ] {
            for _ in 0..quota {
                let response = server.post(path).add_header("host", "localhost").await;
                assert_ne!(
                    response.status_code(),
                    StatusCode::TOO_MANY_REQUESTS,
                    "{path}"
                );
            }
            let response = server.post(path).add_header("host", "localhost").await;
            assert_eq!(
                response.status_code(),
                StatusCode::TOO_MANY_REQUESTS,
                "{path}"
            );
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn built_in_rate_limit_on_all_requests_spares_only_info() {
        let server = server_with_built_in_rate_limits("1r/m").await;
        let response = server.get("/").add_header("host", "localhost").await;
        assert_ne!(response.status_code(), StatusCode::TOO_MANY_REQUESTS);

        // Rejected before authentication looks the token up.
        let response = server
            .method(Method::from_bytes(b"LOCK").unwrap(), "/pub/file.txt")
            .add_header("host", Keypair::random().public_key().z32())
            .add_header(header::AUTHORIZATION, "Bearer unknown")
            .await;
        response.assert_status(StatusCode::TOO_MANY_REQUESTS);
        for path in ["/", "/events/", "/session", "/auth/grant/sessions"] {
            let response = server.get(path).add_header("host", "localhost").await;
            assert_eq!(
                response.status_code(),
                StatusCode::TOO_MANY_REQUESTS,
                "{path}"
            );
        }
        // A path and method that no route handles.
        let response = server
            .post("/unrouted")
            .add_header("host", "localhost")
            .await;
        response.assert_status(StatusCode::TOO_MANY_REQUESTS);

        server.get("/info").await.assert_status(StatusCode::OK);
        server.get("/info").await.assert_status(StatusCode::OK);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rate_limited_upload_closes_the_connection() {
        let server = server_with_built_in_rate_limits("1r/m").await;
        let response = server.get("/").add_header("host", "localhost").await;
        assert_ne!(response.status_code(), StatusCode::TOO_MANY_REQUESTS);

        let response = server
            .put("/pub/file.txt")
            .add_header("host", Keypair::random().public_key().z32())
            .bytes("hello".into())
            .await;
        response.assert_status(StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.header(header::CONNECTION), "close");
    }

    #[tokio::test]
    async fn only_direct_listeners_mark_their_requests() {
        let trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
        for (config, is_marked) in [
            (ClientIdentityToml::Direct {}, true),
            (
                ClientIdentityToml::ProxyProtocol {
                    trusted_proxies: trusted_proxies.clone(),
                },
                false,
            ),
            (
                ClientIdentityToml::HttpHeader {
                    header: "X-Real-IP".into(),
                    trusted_proxies,
                },
                false,
            ),
        ] {
            let router = Router::new().route(
                "/",
                get(
                    |identity: Option<Extension<DirectClientIdentity>>| async move {
                        identity.is_some().to_string()
                    },
                ),
            );
            let (router, _) = configure_client_identity(router, &config, "test").unwrap();
            let server = TestServer::new(router);

            let response = server.get("/").add_header("X-Real-IP", "203.0.113.1").await;

            response.assert_text(is_marked.to_string());
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn info_is_public_and_reports_features() {
        let context = AppContext::test_with_config(|c| {
            c.drive.rate_limits = vec![PathLimit {
                path: GlobPattern::new("/info"),
                method: HttpMethod(Method::GET),
                quota: "1r/m".parse().unwrap(),
                key: LimitKeyType::User,
                burst: None,
                whitelist: Vec::new(),
            }];
        })
        .await;
        let router = ClientServer::create_router(Arc::clone(&context)).unwrap();
        let server = TestServer::new(router);

        let response = server.get("/info").await;

        response.assert_status(StatusCode::OK);
        response.assert_header(header::CONTENT_TYPE, "application/json");
        response.assert_header(header::CACHE_CONTROL, "no-store");
        response.assert_json(&serde_json::json!({
            "features": ["path-addressed-storage", "grant-proof-logout", "grant-delegation", "webdav-locks", "batch-read", "websites", "inbox"]
        }));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn cors_headers_setting_controls_cors_headers() {
        const ORIGIN: &str = "https://app.example";

        for cors_headers in [true, false] {
            let context =
                AppContext::test_with_config(|c| c.drive.cors_headers = cors_headers).await;
            let server = TestServer::new(ClientServer::create_router(context).unwrap());

            let response = server.get("/info").add_header(header::ORIGIN, ORIGIN).await;
            let preflight = server
                .method(Method::OPTIONS, "/info")
                .add_header(header::ORIGIN, ORIGIN)
                .add_header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .await;

            for response in [response, preflight] {
                assert_eq!(
                    response
                        .headers()
                        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                    cors_headers,
                    "cors_headers = {cors_headers}"
                );
            }
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn storage_metrics_only_count_resolved_requests_with_low_cardinality_labels() {
        let context = Arc::new(
            AppContext::new_ephemeral(ConfigToml::minimal_test_config(), Keypair::random(), None)
                .await
                .unwrap(),
        );
        let metrics = context.metrics.clone();
        let router = ClientServer::create_router(Arc::clone(&context)).unwrap();
        let server = TestServer::new(router);
        let user = Keypair::random();
        let cookie = signup_cookie(&server, &user, vec![Capability::root()]).await;
        let public_key = user.public_key().z32();
        let unrelated_public_key = Keypair::random().public_key().z32();
        let storage_path = "/pub/metrics-secret.txt";

        server
            .put(&format!(
                "/storage/{public_key}{storage_path}?pubky-host={public_key}"
            ))
            .add_header("pubky-host", public_key.clone())
            .add_header(header::COOKIE, cookie.clone())
            .bytes(vec![1].into())
            .expect_success()
            .await;
        server
            .get(storage_path)
            .add_header("pubky-host", public_key.clone())
            .expect_success()
            .await;
        server
            .get(&format!("/storage/{public_key}{storage_path}"))
            .add_header("pubky-host", unrelated_public_key.clone())
            .expect_success()
            .await;
        server
            .get(&format!("{storage_path}?pubky-host={public_key}"))
            .expect_success()
            .await;
        server
            .get("/favicon.ico")
            .await
            .assert_status(StatusCode::BAD_REQUEST);

        let output = metrics.render().unwrap();
        let samples = output
            .lines()
            .filter(|line| line.starts_with("storage_request_count_total{"))
            .collect::<Vec<_>>();

        assert_eq!(samples.len(), 4, "unexpected metric samples:\n{output}");
        assert!(samples.iter().any(|sample: &&str| {
            sample.contains("addressing_mode=\"path\"")
                && sample.contains("auth_method=\"cookie\"")
                && sample.contains("pubky_host_header=\"matching\"")
                && sample.contains("pubky_host_query=\"true\"")
        }));
        assert!(samples.iter().any(|sample: &&str| {
            sample.contains("addressing_mode=\"legacy\"")
                && sample.contains("auth_method=\"none\"")
                && sample.contains("pubky_host_header=\"matching\"")
                && sample.contains("pubky_host_query=\"false\"")
        }));
        assert!(samples.iter().any(|sample: &&str| {
            sample.contains("addressing_mode=\"path\"")
                && sample.contains("auth_method=\"none\"")
                && sample.contains("pubky_host_header=\"other\"")
                && sample.contains("pubky_host_query=\"false\"")
        }));
        assert!(samples.iter().any(|sample: &&str| {
            sample.contains("addressing_mode=\"legacy\"")
                && sample.contains("auth_method=\"none\"")
                && sample.contains("pubky_host_header=\"absent\"")
                && sample.contains("pubky_host_query=\"true\"")
        }));
        assert!(!output.contains(&public_key));
        assert!(!output.contains(&unrelated_public_key));
        assert!(!output.contains(storage_path));
        assert!(!output.contains(&cookie));
    }
}
