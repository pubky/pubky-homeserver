//! Request-count rate limiting layer.
//!
//! Enforces per-path request-count quotas (`[[drive.rate_limits]]` in config).
//! Each path+method pattern has a governor rate limiter keyed by IP or user.

use axum::response::{IntoResponse, Response};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use futures_util::future::BoxFuture;
use governor::clock::Clock;
use std::{convert::Infallible, sync::atomic::Ordering, task::Poll, time::Duration};
use tower::{Layer, Service};

use crate::client_server::client_identity::DirectClientIdentity;
use crate::shared::quota::{LimitKey, PathLimit};
use crate::shared::HttpError;

use super::limiter_pool::{limit_match_path, LimitKeyExtractionError, LimitTuple};

/// A Tower Layer for request-count rate limiting.
///
/// Matches requests by path and method against configured limits and
/// returns 429 TOO MANY REQUESTS when a limit is exceeded.
///
/// Returns 400 BAD REQUEST if a required request tenant is missing, or 500
/// INTERNAL SERVER ERROR if the verified client address is missing.
#[derive(Debug, Clone)]
pub struct RequestRateLimitLayer {
    limits: Vec<LimitTuple>,
}

impl RequestRateLimitLayer {
    pub fn from_path_limits(mut limits: Vec<PathLimit>) -> Result<Self, String> {
        // Prevent a short-window rejection from consuming a longer-window quota.
        limits.sort_by_key(|limit| Duration::from(limit.quota.time_unit));

        if limits.is_empty() {
            tracing::info!("No path-based request-count rate limits configured ([[drive.rate_limits]] is empty).");
        } else {
            let limits_str = limits
                .iter()
                .map(|limit| format!("\"{limit}\""))
                .collect::<Vec<_>>()
                .join(", ");
            tracing::info!("Path-based rate-limit evaluation order: {limits_str}");
        }
        let limits = limits
            .into_iter()
            .map(LimitTuple::new)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { limits })
    }
}

impl<S> Layer<S> for RequestRateLimitLayer {
    type Service = RequestRateLimitMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        let limits = self.limits.clone();
        RequestRateLimitMiddleware { inner, limits }
    }
}

#[derive(Debug, Clone)]
pub struct RequestRateLimitMiddleware<S> {
    inner: S,
    limits: Vec<LimitTuple>,
}

impl<S> Service<Request<Body>> for RequestRateLimitMiddleware<S>
where
    S: Service<Request<Body>, Response = Response, Error = Infallible> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        if let Err(response) = check_request_count_limits(&self.limits, &req) {
            return Box::pin(async move { Ok(response) });
        }

        // Call the same service instance that poll_ready checked.
        Box::pin(self.inner.call(req))
    }
}

/// Check request-count path limits. Returns an error response if any limit is exceeded.
#[allow(clippy::result_large_err)]
fn check_request_count_limits(limits: &[LimitTuple], req: &Request<Body>) -> Result<(), Response> {
    let path = limit_match_path(req);
    for limit in limits {
        if !limit.is_match(req.method(), &path) {
            continue;
        }
        let key = match limit.extract_key(req) {
            Ok(key) => key,
            Err(LimitKeyExtractionError::MissingClientAddress(error)) => {
                tracing::error!(
                    %error,
                    path = %limit.limit.path.0,
                    method = %limit.limit.method.0,
                    "Missing client address for rate limiting"
                );
                return Err(HttpError::new_with_message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Missing client address for rate limiting",
                )
                .into_response());
            }
            Err(LimitKeyExtractionError::MissingRequestTenant) => {
                tracing::warn!(
                    path = %limit.limit.path.0,
                    method = %limit.limit.method.0,
                    "Missing request tenant for rate limiting"
                );
                return Err(HttpError::new_with_message(
                    StatusCode::BAD_REQUEST,
                    "Failed to extract user for rate limiting",
                )
                .into_response());
            }
        };
        // Check the exact address before grouping IPv6 clients by network.
        if limit.limit.is_whitelisted(&key) {
            continue;
        }

        let bucket_key = match key {
            LimitKey::Ip(ip) => &LimitKey::for_client_network(ip),
            LimitKey::User(_) => &key,
        };
        if let Err(e) = limit.limiter.check_key(bucket_key) {
            let retry_after = e.wait_time_from(limit.limiter.clock().now());
            let retry_after_secs = whole_seconds_rounded_up(retry_after);
            tracing::debug!(
                "Rate limit of {} exceeded for {key}: {e}. Retry after {retry_after_secs}s",
                limit.limit.quota,
            );
            warn_if_local_proxy_is_limited(req, &key);

            return Err(
                HttpError::too_many_requests("Rate limit exceeded", retry_after_secs)
                    .into_response(),
            );
        }
    }
    Ok(())
}

/// The `Retry-After` value for a wait: whole seconds, rounded up so that a
/// client retrying after exactly that long is not rejected again, and at least 1.
fn whole_seconds_rounded_up(wait: Duration) -> u64 {
    (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1)
}

/// Warn, once per listener, when an IP limit rejects a loopback client on a
/// `direct` listener.
///
/// Such a client is almost always a reverse proxy on this machine. Its
/// visitors then share every per-IP limit, which the operator fixes by
/// configuring the listener's client identity.
fn warn_if_local_proxy_is_limited(req: &Request<Body>, key: &LimitKey) {
    let Some(identity) = req.extensions().get::<DirectClientIdentity>() else {
        return;
    };
    if !matches!(key, LimitKey::Ip(ip) if ip.is_loopback()) {
        return;
    }
    if identity.proxy_warned.swap(true, Ordering::Relaxed) {
        return;
    }
    tracing::warn!(
        listener = identity.listener,
        "Rate limited a client on this machine. If it is a reverse proxy, all its visitors \
         share one per-IP rate limit: set `drive.icann_client_identity` or \
         `drive.pubky_client_identity` for this listener (see docs/DEPLOY.md, \
         \"Client addresses and rate limits\")."
    );
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{atomic::AtomicUsize, Arc},
        time::Duration,
    };

    use axum::extract::{ConnectInfo, Path};
    use axum::http::{header::RETRY_AFTER, Method};
    use axum::response::IntoResponse;
    use axum::{
        middleware,
        routing::{get, post},
        Router,
    };
    use axum_server::Server;
    use pubky_common::crypto::{Keypair, PublicKey};
    use reqwest::{Client, Response};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::JoinHandle;
    use tower::ServiceExt;
    use tower_cookies::CookieManagerLayer;
    use tracing::{Event, Level, Subscriber};
    use tracing_subscriber::layer::{Context, SubscriberExt};

    use crate::client_server::client_identity::{
        with_http_header_identity, ClientIdentityAcceptor, HeaderClientIp,
    };
    use crate::client_server::middleware::request_tenant::RequestTenant;
    use crate::client_server::routes::tenants::LEGACY_STORAGE_ROUTE;
    use crate::shared::quota::{GlobPattern, HttpMethod, LimitKeyType};
    use crate::shared::webdav::WebDavPathAxum;
    use crate::shared::HttpResult;
    use crate::ClientIdentityToml;

    use crate::shared::test_service::ReadinessRequiredService;

    use super::*;

    /// Counts the warnings logged while it is the subscriber.
    struct WarningCounter(Arc<AtomicUsize>);

    impl<S: Subscriber> tracing_subscriber::Layer<S> for WarningCounter {
        fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
            if *event.metadata().level() == Level::WARN {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The number of warnings logged when two `direct` listeners each reject a
    /// client at `ip` several times.
    fn warnings_from_two_direct_listeners(ip: &str) -> usize {
        let layer = RequestRateLimitLayer::from_path_limits(vec![ip_limit()]).unwrap();
        let warnings = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(WarningCounter(warnings.clone()));

        tracing::subscriber::with_default(subscriber, || {
            for listener in ["first", "second"] {
                let identity = DirectClientIdentity::new(listener);
                let rejections = (0..4)
                    .filter(|_| {
                        let mut request = Request::post("/upload").body(Body::empty()).unwrap();
                        request
                            .extensions_mut()
                            .insert(HeaderClientIp(ip.parse().unwrap()));
                        request.extensions_mut().insert(identity.clone());
                        check_request_count_limits(&layer.limits, &request).is_err()
                    })
                    .count();
                assert!(rejections > 1, "{listener}: {rejections}");
            }
        });
        warnings.load(Ordering::Relaxed)
    }

    #[tokio::test]
    async fn warns_once_per_direct_listener_that_limits_a_loopback_client() {
        assert_eq!(warnings_from_two_direct_listeners("127.0.0.1"), 2);
        assert_eq!(warnings_from_two_direct_listeners("::1"), 2);
        // A remote client is itself, not a proxy on this machine.
        assert_eq!(warnings_from_two_direct_listeners("203.0.113.1"), 0);
    }

    #[tokio::test]
    async fn calls_the_service_instance_that_was_polled_ready() {
        let mut service = RequestRateLimitLayer::from_path_limits(vec![])
            .unwrap()
            .layer(ReadinessRequiredService::default());

        for _ in 0..2 {
            let request = Request::new(Body::empty());
            let response = service.ready().await.unwrap().call(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
    }

    async fn upload_handler() -> HttpResult<impl IntoResponse> {
        Ok((StatusCode::CREATED, ()))
    }

    async fn download_handler() -> HttpResult<impl IntoResponse> {
        Ok((StatusCode::OK, ()))
    }

    /// Returns the storage path a legacy storage handler would access.
    async fn legacy_storage_handler(Path(path): Path<WebDavPathAxum>) -> String {
        path.to_string()
    }

    async fn start_server(config: Vec<PathLimit>) -> SocketAddr {
        start_server_with_identity(config, ClientIdentityToml::Direct {}).await
    }

    async fn start_server_with_identity(
        config: Vec<PathLimit>,
        identity: ClientIdentityToml,
    ) -> SocketAddr {
        let app = Router::new()
            .route("/upload", post(upload_handler))
            .route("/download", get(download_handler))
            .route("/storage/{user_z32}/{*path}", get(download_handler))
            .route(LEGACY_STORAGE_ROUTE, get(legacy_storage_handler))
            .layer(
                RequestRateLimitLayer::from_path_limits(config)
                    .expect("valid test request-count rate limit"),
            )
            .layer(CookieManagerLayer::new())
            .layer(middleware::from_fn(RequestTenant::resolve));

        let acceptor = ClientIdentityAcceptor::from_config(&identity).unwrap();
        let app = match &identity {
            ClientIdentityToml::HttpHeader { header, .. } => {
                with_http_header_identity(app, header).unwrap()
            }
            ClientIdentityToml::Direct {} | ClientIdentityToml::ProxyProtocol { .. } => app,
        };
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            0,
        ))
        .await
        .unwrap();
        let socket = listener.local_addr().unwrap();
        let server = Server::<SocketAddr>::from_listener(listener);

        tokio::spawn(async move {
            server
                .acceptor(acceptor)
                .serve(app.into_make_service())
                .await
                .unwrap();
        });

        socket
    }

    fn ip_limit() -> PathLimit {
        PathLimit {
            path: GlobPattern::new("/upload"),
            method: HttpMethod(Method::POST),
            quota: "1r/m".parse().unwrap(),
            key: LimitKeyType::Ip,
            burst: None,
            whitelist: Vec::new(),
        }
    }

    fn header_config(trusted_peer: &str) -> ClientIdentityToml {
        ClientIdentityToml::HttpHeader {
            header: "X-Real-IP".into(),
            trusted_proxies: vec![trusted_peer.parse().unwrap()],
        }
    }

    #[tokio::test]
    async fn http_header_resolves_each_request_on_the_same_connection() {
        let socket =
            start_server_with_identity(vec![ip_limit()], header_config("127.0.0.1/32")).await;
        let mut stream = tokio::net::TcpStream::connect(socket).await.unwrap();
        // Pipeline requests on one TCP connection, including a mapped IPv4 alias.
        let mut requests = String::new();
        for ip in ["198.51.100.1", "::ffff:198.51.100.1", "2001:db8::1"] {
            requests.push_str(&format!(
                "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nX-Real-IP: {ip}\r\n\r\n"
            ));
        }
        requests.push_str("POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nX-Real-IP: 2001:db8::1\r\nConnection: close\r\n\r\n");
        stream.write_all(requests.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        let statuses: Vec<_> = response
            .split("HTTP/1.1 ")
            .skip(1)
            .map(|line| {
                line.split_whitespace()
                    .next()
                    .expect("response status code")
            })
            .collect();
        assert_eq!(statuses, ["201", "429", "201", "429"], "{response}");
    }

    #[tokio::test]
    async fn ipv6_clients_share_a_quota_except_for_whitelisted_addresses() {
        let whitelisted = "2001:db8:1:2::7";
        let mut limit = ip_limit();
        limit.whitelist.push(whitelisted.parse().unwrap());
        let socket = start_server_with_identity(vec![limit], header_config("127.0.0.1/32")).await;
        let client = Client::new();
        let url = format!("http://{socket}/upload");

        for (ip, expected) in [
            (whitelisted, StatusCode::CREATED),
            ("2001:db8:1:2::1", StatusCode::CREATED),
            ("2001:db8:1:2:8000::2", StatusCode::TOO_MANY_REQUESTS),
            (whitelisted, StatusCode::CREATED),
            ("2001:db8:1:3::1", StatusCode::CREATED),
        ] {
            let response = client
                .post(&url)
                .header("x-real-ip", ip)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{ip}");
        }
    }

    #[tokio::test]
    async fn http_header_rejects_untrusted_connection_before_http() {
        let socket = start_server_with_identity(vec![], header_config("192.0.2.0/24")).await;
        let mut stream = tokio::net::TcpStream::connect(socket).await.unwrap();
        // Send no HTTP bytes: the peer alone must be enough to reject it.
        let mut byte = [0];
        let result = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .expect("untrusted connection must close without waiting for HTTP");
        match result {
            Ok(length) => assert_eq!(length, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
    }

    #[tokio::test]
    async fn http_header_rejects_invalid_values() {
        for (peer, headers, expected) in [
            ("127.0.0.1/32", vec![], StatusCode::BAD_REQUEST),
            ("127.0.0.1/32", vec![""], StatusCode::BAD_REQUEST),
            ("127.0.0.1/32", vec!["garbage"], StatusCode::BAD_REQUEST),
            (
                "127.0.0.1/32",
                vec!["198.51.100.1:80"],
                StatusCode::BAD_REQUEST,
            ),
            (
                "127.0.0.1/32",
                vec!["198.51.100.1, 198.51.100.2"],
                StatusCode::BAD_REQUEST,
            ),
            (
                "127.0.0.1/32",
                vec!["198.51.100.1", "198.51.100.1"],
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let socket = start_server_with_identity(vec![], header_config(peer)).await;
            let mut request = Client::new()
                .post(format!("http://{socket}/upload"))
                .header("x-forwarded-for", "198.51.100.1");
            for value in headers {
                request = request.header("x-real-ip", value);
            }
            assert_eq!(request.send().await.unwrap().status(), expected);
        }
    }

    #[tokio::test]
    async fn raw_connect_info_does_not_satisfy_ip_limit() {
        let limit = LimitTuple::new(ip_limit()).unwrap();
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))));

        let response = check_request_count_limits(&[limit], &request).unwrap_err();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn missing_request_tenant_remains_bad_request() {
        let mut path_limit = ip_limit();
        path_limit.key = LimitKeyType::User;
        let limit = LimitTuple::new(path_limit).unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .body(Body::empty())
            .unwrap();

        let response = check_request_count_limits(&[limit], &request).unwrap_err();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn limit_on_all_paths_covers_targets_that_are_not_paths() {
        let mut path_limit = ip_limit();
        path_limit.path = GlobPattern::new("/**");
        path_limit.method = "*".parse().unwrap();
        let limits = [LimitTuple::new(path_limit).unwrap()];

        let request = |method: Method, target: &str| {
            let mut request = Request::builder()
                .method(method)
                .uri(target)
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(HeaderClientIp("203.0.113.1".parse().unwrap()));
            request
        };
        // Use up the limit of one request per minute.
        check_request_count_limits(&limits, &request(Method::GET, "/")).unwrap();

        for (method, target) in [(Method::OPTIONS, "*"), (Method::CONNECT, "example.com:443")] {
            let response =
                check_request_count_limits(&limits, &request(method, target)).expect_err(target);
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{target}");
        }
    }

    async fn proxy_request(socket: SocketAddr, source_ip: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(socket).await.unwrap();
        let request = format!(
            "PROXY TCP4 {source_ip} 127.0.0.1 12345 80\r\nPOST /upload HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn direct_client_cannot_change_rate_limit_key_with_forwarding_headers() {
        let socket = start_server(vec![ip_limit()]).await;
        let client = Client::new();
        let url = format!("http://{socket}/upload");

        for (header_ip, expected_status) in [
            ("198.51.100.1", StatusCode::CREATED),
            ("198.51.100.2", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let response = client
                .post(&url)
                .header("x-forwarded-for", header_ip)
                .header("x-real-ip", header_ip)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status);
        }
    }

    #[tokio::test]
    async fn proxy_protocol_uses_claimed_client_ip_for_rate_limits() {
        let mode = ClientIdentityToml::ProxyProtocol {
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        };
        let socket = start_server_with_identity(vec![ip_limit()], mode).await;

        let first = proxy_request(socket, "198.51.100.1").await;
        let second = proxy_request(socket, "198.51.100.1").await;
        let third = proxy_request(socket, "198.51.100.2").await;

        assert!(first.starts_with("HTTP/1.0 201"), "{first}");
        assert!(second.starts_with("HTTP/1.0 429"), "{second}");
        assert!(third.starts_with("HTTP/1.0 201"), "{third}");
    }

    #[tokio::test]
    async fn proxy_protocol_rejects_missing_preface_and_untrusted_peer() {
        for (trusted_peer, preface) in [
            ("127.0.0.1/32", ""), // Trusted peer, but no PROXY preface.
            (
                "192.0.2.0/24",
                "PROXY TCP4 198.51.100.1 127.0.0.1 12345 80\r\n",
            ),
        ] {
            let config = ClientIdentityToml::ProxyProtocol {
                trusted_proxies: vec![trusted_peer.parse().unwrap()],
            };
            let socket = start_server_with_identity(vec![ip_limit()], config).await;
            let mut stream = tokio::net::TcpStream::connect(socket).await.unwrap();
            let request = format!("{preface}POST /upload HTTP/1.0\r\nHost: localhost\r\n\r\n");
            if let Err(error) = stream.write_all(request.as_bytes()).await {
                assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ));
            }

            let mut response = Vec::new();
            match stream.read_to_end(&mut response).await {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                Err(error) => panic!("unexpected read error: {error}"),
            }
            assert!(response.is_empty(), "{trusted_peer}: {response:?}");
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_limit_parallel_requests_with_ip_key() {
        let path_limit = PathLimit {
            path: GlobPattern::new("/upload"),
            method: HttpMethod(Method::POST),
            quota: "1r/m".parse().unwrap(),
            key: LimitKeyType::Ip,
            burst: None,
            whitelist: Vec::new(),
        };
        let socket = start_server(vec![path_limit]).await;

        fn send_request(socket: SocketAddr) -> JoinHandle<Response> {
            tokio::spawn(async move {
                let client = Client::new();
                client
                    .post(format!("http://{}/upload", socket))
                    .send()
                    .await
                    .unwrap()
            })
        }

        let handle1 = send_request(socket);
        let handle2 = send_request(socket);

        let (res1, res2) = tokio::try_join!(handle1, handle2).unwrap();
        assert_eq!(res1.status(), StatusCode::CREATED);
        assert_eq!(res2.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_limit_parallel_requests_with_user_key() {
        let path_limit = PathLimit {
            path: GlobPattern::new("/upload"),
            method: HttpMethod(Method::POST),
            quota: "1r/m".parse().unwrap(),
            key: LimitKeyType::User,
            burst: None,
            whitelist: Vec::new(),
        };
        let socket = start_server(vec![path_limit]).await;

        fn send_request(socket: SocketAddr, user_pubkey: PublicKey) -> JoinHandle<Response> {
            tokio::spawn(async move {
                let client = Client::new();
                client
                    .post(format!(
                        "http://{}/upload?pubky-host={}",
                        socket,
                        user_pubkey.z32()
                    ))
                    .send()
                    .await
                    .unwrap()
            })
        }

        let user1_pubkey = Keypair::random().public_key();
        let handle1 = send_request(socket, user1_pubkey.clone());
        let handle2 = send_request(socket, user1_pubkey.clone());
        let user2_pubkey = Keypair::random().public_key();
        let handle3 = send_request(socket, user2_pubkey.clone());

        let (res1, res2, res3) = tokio::try_join!(handle1, handle2, handle3).unwrap();

        let mut user1_statuses = [res1.status(), res2.status()];
        user1_statuses.sort_by_key(|s| s.as_u16());
        assert_eq!(
            user1_statuses,
            [StatusCode::CREATED, StatusCode::TOO_MANY_REQUESTS],
            "user1 should have exactly one success and one rate-limited response"
        );
        assert_eq!(res3.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn path_addressed_storage_uses_storage_path_and_owner_for_limits() {
        let path_limit = PathLimit {
            path: GlobPattern::new("/pub/*"),
            method: HttpMethod(Method::GET),
            quota: "1r/m".parse().unwrap(),
            key: LimitKeyType::User,
            burst: None,
            whitelist: Vec::new(),
        };
        let socket = start_server(vec![path_limit]).await;
        let owner = Keypair::random().public_key();
        let other = Keypair::random().public_key();
        let url = format!("http://{socket}/storage/{}/pub/file.txt", owner.z32());
        let client = Client::new();

        let first = client
            .get(&url)
            .header("pubky-host", other.z32())
            .send()
            .await
            .unwrap();
        let second = client
            .get(&url)
            .header("pubky-host", other.z32())
            .send()
            .await
            .unwrap();

        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// Sends `raw_path` unchanged, so no client can clean up the URL first.
    /// Returns the status code and body.
    async fn raw_request(
        socket: SocketAddr,
        method: &str,
        raw_path: &str,
        owner: &PublicKey,
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(socket).await.unwrap();
        let request = format!(
            "{method} {raw_path} HTTP/1.1\r\nHost: localhost\r\npubky-host: {}\r\nConnection: close\r\n\r\n",
            owner.z32()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, body.to_string())
    }

    async fn raw_get(socket: SocketAddr, raw_path: &str, owner: &PublicKey) -> (u16, String) {
        raw_request(socket, "GET", raw_path, owner).await
    }

    fn storage_get_limit(path: &str, key: LimitKeyType) -> PathLimit {
        PathLimit {
            path: GlobPattern::new(path),
            method: HttpMethod(Method::GET),
            quota: "1r/m".parse().unwrap(),
            key,
            burst: None,
            whitelist: Vec::new(),
        }
    }

    /// Encoded separators, repeated slashes, and dot segments share the quota
    /// of the storage path they access, in either order.
    #[tokio::test]
    async fn encoded_legacy_paths_share_storage_path_quota() {
        let socket = start_server(vec![storage_get_limit("/pub/*", LimitKeyType::User)]).await;
        for alias in [
            "/%70ub/file",
            "/pub%2Ffile",
            "/pub//file",
            "//pub/file",
            "/pub/./file",
            "/pub/dir/../file",
            "/dir/%2E%2E/pub/file",
        ] {
            for (first, second) in [("/pub/file", alias), (alias, "/pub/file")] {
                // A new owner starts with a full user quota.
                let owner = Keypair::random().public_key();
                let response = raw_get(socket, first, &owner).await;
                assert_eq!(response, (200, "/pub/file".into()), "{first}");
                let status = raw_get(socket, second, &owner).await.0;
                assert_eq!(status, 429, "{second} after {first}");
            }
        }
    }

    /// Paths are decoded once: a literal `%70` names a different file than `p`.
    #[tokio::test]
    async fn double_encoded_legacy_paths_decode_once() {
        let socket = start_server(vec![storage_get_limit("/pub/p.txt", LimitKeyType::User)]).await;
        let owner = Keypair::random().public_key();

        let response = raw_get(socket, "/pub/%70.txt", &owner).await;
        assert_eq!(response, (200, "/pub/p.txt".into()));
        // `%2570` names the literal file `%70.txt`, which the rule does not cover.
        let response = raw_get(socket, "/pub/%2570.txt", &owner).await;
        assert_eq!(response, (200, "/pub/%70.txt".into()));
        assert_eq!(raw_get(socket, "/pub/p.txt", &owner).await.0, 429);
    }

    /// Paths that fail to decode or normalize keep raw-path limiting, and the
    /// handler's extractor rejects them before any storage access.
    #[tokio::test]
    async fn invalid_legacy_paths_keep_raw_limits_and_are_rejected() {
        let socket = start_server(vec![storage_get_limit("/pub/*", LimitKeyType::User)]).await;
        for invalid in [
            "/pub/%FF",                 // Invalid UTF-8.
            "/pub/%2E%2E%2F%2E%2E%2Fx", // Traversal above the root.
            "/pub/a%5Cb",               // Backslash.
            "/pub/a%0Ab",               // Control character.
            "/pub/a%20",                // Trailing whitespace.
        ] {
            let owner = Keypair::random().public_key();
            assert_eq!(raw_get(socket, invalid, &owner).await.0, 400, "{invalid}");
            // The raw path matches `/pub/*`, so the rejected request used the quota.
            assert_eq!(raw_get(socket, invalid, &owner).await.0, 429, "{invalid}");
        }
    }

    /// Legacy and `/storage/{owner}/...` requests for one file share a quota.
    #[tokio::test]
    async fn legacy_and_storage_routes_share_limits() {
        let socket = start_server(vec![storage_get_limit("/pub/*", LimitKeyType::User)]).await;
        for storage_first in [false, true] {
            let owner = Keypair::random().public_key();
            let mut paths = [
                "/%70ub/file".to_string(),
                format!("/storage/{}/pub/file", owner.z32()),
            ];
            if storage_first {
                paths.reverse();
            }
            let [first, second] = &paths;
            assert_eq!(raw_get(socket, first, &owner).await.0, 200, "{first}");
            let status = raw_get(socket, second, &owner).await.0;
            assert_eq!(status, 429, "{second} after {first}");
        }
    }

    /// Storage path matching keeps per-user keys, method filters, and whitelists.
    #[tokio::test]
    async fn encoded_legacy_paths_keep_key_method_and_whitelist_rules() {
        let whitelisted = Keypair::random().public_key();
        let mut limit = storage_get_limit("/pub/*", LimitKeyType::User);
        limit.whitelist = vec![LimitKey::User(whitelisted.clone())];
        let socket = start_server(vec![limit]).await;
        let owner = Keypair::random().public_key();
        let other = Keypair::random().public_key();

        assert_eq!(raw_get(socket, "/%70ub/file", &owner).await.0, 200);
        assert_eq!(raw_get(socket, "/%70ub/file", &owner).await.0, 429);
        // A GET rule does not limit HEAD.
        let status = raw_request(socket, "HEAD", "/%70ub/file", &owner).await.0;
        assert_eq!(status, 200);
        // Each user has a separate quota.
        assert_eq!(raw_get(socket, "/%70ub/file", &other).await.0, 200);
        // Whitelisted users are never limited.
        for _ in 0..3 {
            assert_eq!(raw_get(socket, "/%70ub/file", &whitelisted).await.0, 200);
        }
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(whole_seconds_rounded_up(Duration::ZERO), 1);
        assert_eq!(whole_seconds_rounded_up(Duration::from_millis(400)), 1);
        assert_eq!(whole_seconds_rounded_up(Duration::from_secs(2)), 2);
        assert_eq!(whole_seconds_rounded_up(Duration::from_millis(2001)), 3);
    }

    /// A `429 Too Many Requests` response must carry a `Retry-After: <seconds>` header whose value
    /// reflects the configured quota (here `1r/m`, so callers should wait ~60 seconds) and is at
    /// least one second.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rate_limited_response_includes_retry_after_header() {
        let path_limit = PathLimit {
            path: GlobPattern::new("/upload"),
            method: HttpMethod(Method::POST),
            quota: "1r/m".parse().unwrap(),
            key: LimitKeyType::Ip,
            burst: None,
            whitelist: Vec::new(),
        };
        let socket = start_server(vec![path_limit]).await;
        let path = format!("http://{}/upload", socket);

        // First request consumes the only allowed cell for this minute.
        let first_req = Client::new().post(&path).send().await.unwrap();
        assert_eq!(first_req.status(), StatusCode::CREATED);

        // Second request is rate-limited and must report how long to wait.
        let second_req = Client::new().post(&path).send().await.unwrap();
        assert_eq!(second_req.status(), StatusCode::TOO_MANY_REQUESTS);

        let retry_after = second_req
            .headers()
            .get(RETRY_AFTER)
            .expect("429 response must include a Retry-After header");
        let delay_secs: u64 = String::from_utf8_lossy(retry_after.as_bytes())
            .parse()
            .expect("Retry-After should be an integer number of seconds");

        assert!(delay_secs >= 1, "Retry-After must be at least one second");
        assert!(delay_secs <= 60, "Retry-After should not exceed the quota");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn short_window_rejection_does_not_consume_long_window_quota() {
        let long_window = PathLimit {
            path: GlobPattern::new("/upload"),
            method: HttpMethod(Method::POST),
            quota: "2r/m".parse().unwrap(),
            key: LimitKeyType::Ip,
            burst: None,
            whitelist: Vec::new(),
        };
        let short_window = PathLimit {
            path: GlobPattern::new("/upload"),
            method: HttpMethod(Method::POST),
            quota: "1r/s".parse().unwrap(),
            key: LimitKeyType::Ip,
            burst: None,
            whitelist: Vec::new(),
        };
        let socket = start_server(vec![long_window, short_window]).await;
        let client = Client::new();
        let url = format!("http://{socket}/upload");

        let first = client.post(&url).send().await.unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);

        let second = client.post(&url).send().await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);

        tokio::time::sleep(Duration::from_millis(1_100)).await;

        let third = client.post(&url).send().await.unwrap();
        assert_eq!(third.status(), StatusCode::CREATED);
    }

    #[test]
    fn layer_rejects_mismatched_whitelist_keys() {
        for key in [LimitKeyType::Ip, LimitKeyType::User] {
            let mut limit = ip_limit();
            limit.key = key;
            limit.whitelist = vec![
                LimitKey::Ip(Ipv4Addr::LOCALHOST.into()),
                LimitKey::User(Keypair::random().public_key()),
            ];

            let error = RequestRateLimitLayer::from_path_limits(vec![limit]).unwrap_err();

            assert!(error.contains("Whitelist key type mismatch"), "{error}");
        }
    }

    #[tokio::test]
    async fn layer_accepts_matching_whitelist_keys() {
        for whitelist_key in [
            LimitKey::Ip(Ipv4Addr::LOCALHOST.into()),
            LimitKey::User(Keypair::random().public_key()),
        ] {
            let mut limit = ip_limit();
            limit.key = whitelist_key.get_type();
            limit.whitelist = vec![whitelist_key];

            RequestRateLimitLayer::from_path_limits(vec![limit]).unwrap();
        }
    }

    #[test]
    fn test_path_limit_accepts_request_count_quota() {
        let limit = PathLimit {
            path: GlobPattern::new("/session"),
            method: HttpMethod(Method::POST),
            quota: "10r/m".parse().unwrap(),
            key: LimitKeyType::Ip,
            burst: None,
            whitelist: Vec::new(),
        };
        assert!(limit.validate().is_ok());
    }
}
