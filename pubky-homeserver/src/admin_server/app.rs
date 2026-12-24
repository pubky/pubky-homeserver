use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::origin_rejection::reject_requests_with_origin;
use super::routes::{
    admin_events, dav, delete_entry,
    disable_users::{disable_user, enable_user},
    generate_signup_token, info, root, signup_tokens, user_quota, users,
};
use super::trace::with_trace_layer;
use super::{app_state::AppState, auth_middleware::AdminAuthLayer};
use crate::AppContext;
use crate::{
    shared::{drain_listener, reject_allow},
    AppContextBuildError,
};
use axum::routing::{delete, post};
use axum::{http::Method, middleware, routing::get, Router};
use axum_server::Handle;
use tokio::task::JoinHandle;

use crate::shared::webdav::endpoint as dav_endpoint;

/// Admin password protected router.
fn create_protected_router(password: &str) -> Router<AppState> {
    Router::new()
        .route(
            "/generate_signup_token",
            get(generate_signup_token::generate_signup_token)
                .post(generate_signup_token::generate_signup_token_with_limits)
                .head(reject_allow([Method::GET, Method::POST]))
                .fallback(reject_allow([Method::GET, Method::POST])),
        )
        .route("/info", get(info::info))
        .route(
            "/events-stream",
            get(admin_events::feed_stream)
                .head(reject_allow([Method::GET]))
                .fallback(reject_allow([Method::GET])),
        )
        .route("/signup_tokens", get(signup_tokens::list_signup_tokens))
        .route("/webdav/{*entry_path}", delete(delete_entry::delete_entry))
        .route("/users", get(users::list_users))
        .route("/users/{pubkey}", get(users::get_user))
        .route("/users/{pubkey}/disable", post(disable_user))
        .route("/users/{pubkey}/enable", post(enable_user))
        .route(
            "/users/{pubkey}/quota",
            get(user_quota::get_user_quota).patch(user_quota::patch_user_quota),
        )
        .layer(AdminAuthLayer::new(password.to_string()))
}

/// Public router without any authentication.
/// NO PASSWORD PROTECTION!
fn create_public_router() -> Router<AppState> {
    Router::new().route("/", get(root::handler))
}

/// Create the app
pub(crate) fn create_app(state: AppState) -> axum::routing::IntoMakeService<Router> {
    let admin_router = create_protected_router(state.admin_password());
    let public_router = create_public_router();
    let app = Router::new()
        .merge(admin_router)
        .merge(public_router)
        // WebDAV runs under the same origin rejection as the rest of the admin
        // server: it authenticates with Basic auth, which a browser caches and
        // attaches itself, so a page must never be able to drive it. Native
        // clients send no `Origin` and pass through — see `origin_rejection`.
        // There is deliberately no CORS layer on the admin share: origin
        // rejection stands in for one, so `dav_endpoint::with_cors` is not used
        // here (it is on the anonymous client share, which has no such guard).
        .merge(dav_endpoint::router(dav::dav_handler))
        .with_state(state)
        // Outermost of the routes' layers, so it runs before any authentication.
        // There is deliberately no CORS layer: see `origin_rejection`.
        .layer(middleware::from_fn(reject_requests_with_origin));

    with_trace_layer(app).into_make_service()
}

/// Errors that can occur when building a `AdminServer`.
#[derive(thiserror::Error, Debug)]
pub enum AdminServerBuildError {
    /// Failed to create admin server.
    #[error("Failed to create admin server: {0}")]
    Server(anyhow::Error),

    /// Failed to build the AppContext.
    #[error("Failed to build AppContext: {0}")]
    AppContext(AppContextBuildError),
}

/// Admin server
///
/// This server is protected by the admin auth middleware.
///
/// When dropped, the server will stop.
pub struct AdminServer {
    http_handle: Handle<SocketAddr>,
    join_handle: JoinHandle<()>,
    socket: SocketAddr,
    password: String,
}

impl AdminServer {
    /// Create a new admin server from a data directory path.
    pub async fn from_data_dir_path(data_dir_path: PathBuf) -> Result<Self, AdminServerBuildError> {
        let context = AppContext::from_persistent_dir(data_dir_path)
            .await
            .map_err(AdminServerBuildError::AppContext)?;
        Self::start(Arc::new(context)).await
    }

    /// Run the admin server.
    pub async fn start(context: Arc<AppContext>) -> Result<Self, AdminServerBuildError> {
        let state = AppState::new(Arc::clone(&context));
        let socket = context.config_toml.admin.listen_socket;
        let app = create_app(state);
        let listener = std::net::TcpListener::bind(socket)
            .map_err(|e| AdminServerBuildError::Server(e.into()))?;
        let socket = listener
            .local_addr()
            .map_err(|e| AdminServerBuildError::Server(e.into()))?;
        let http_handle = Handle::new();
        let inner_http_handle = http_handle.clone();
        let server =
            axum_server::from_tcp(listener).map_err(|e| AdminServerBuildError::Server(e.into()))?;
        let join_handle = tokio::spawn(async move {
            server
                .handle(inner_http_handle)
                .serve(app)
                .await
                .unwrap_or_else(|e| tracing::error!("Admin server error: {}", e));
        });
        Ok(Self {
            http_handle,
            socket,
            join_handle,
            password: context.config_toml.admin.admin_password.clone(),
        })
    }

    /// Get the socket address of the admin server.
    pub fn listen_socket(&self) -> SocketAddr {
        self.socket
    }

    /// Create a signup token for the given homeserver.
    pub async fn create_signup_token(&self) -> anyhow::Result<String> {
        let admin_socket = self.listen_socket();
        let url = format!("http://{}/generate_signup_token", admin_socket);
        let response = reqwest::Client::new()
            .get(url)
            .header("X-Admin-Password", &self.password)
            .send()
            .await?;
        let response = response.error_for_status()?;
        let body = response.text().await?;
        Ok(body)
    }

    /// Stop accepting connections and wait until the requests in flight have
    /// finished, for at most `grace`.
    pub(crate) async fn drain(mut self, grace: Duration) {
        drain_listener(&self.http_handle, &mut self.join_handle, grace).await;
    }
}

impl Drop for AdminServer {
    fn drop(&mut self) {
        self.http_handle
            .graceful_shutdown(Some(Duration::from_secs(5)));
        self.join_handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use axum::http::{
        header::{ALLOW, CONTENT_SECURITY_POLICY, VARY},
        Method, StatusCode,
    };
    use axum_test::TestServer;
    use base64::Engine;
    use pubky_common::crypto::{Keypair, PublicKey};

    use crate::admin_server::AdminAuthExt;
    use crate::persistence::sql::{entry::EntryRepository, signup_code::SignupCode};
    use crate::services::user_service::FILE_METADATA_SIZE;
    use crate::shared::quota::{BandwidthQuota, UserQuota};
    use crate::shared::webdav::{EntryPath, StoragePath};
    use crate::storage_config::StorageConfigToml;

    use super::*;

    fn bw(s: &str) -> BandwidthQuota {
        BandwidthQuota::from_str(s).unwrap()
    }

    fn create_test_server(context: &Arc<AppContext>) -> TestServer {
        AppState::test_server(context)
    }

    /// Seed `paths` as PUT events for a fresh random user, returning that user's pubkey.
    /// Within a test's fresh database, event ids are assigned in `paths` order starting at 1.
    async fn seed_put_events(
        context: &AppContext,
        paths: &[&str],
    ) -> pubky_common::crypto::PublicKey {
        use crate::persistence::sql::events::EventType;
        use crate::shared::webdav::{EntryPath, StoragePath};
        use pubky_common::crypto::{Hash, Keypair};

        let pubkey = Keypair::random().public_key();
        let user = context.user_service.create(&pubkey).await.unwrap();
        for p in paths {
            let path = EntryPath::new(pubkey.clone(), StoragePath::new(p).unwrap());
            context
                .events_service
                .create_event(
                    user.id,
                    EventType::Put {
                        content_hash: Hash::from_bytes([0; 32]),
                    },
                    &path,
                    &mut context.sql_db.pool().into(),
                )
                .await
                .unwrap();
        }
        pubkey
    }

    /// GET the admin event stream in **batch** mode (no `live`) and return the raw SSE
    /// body, asserting a 200 with `Cache-Control: no-store`. Only use for non-live requests —
    /// the body is finite, so it can be buffered to a string.
    async fn admin_stream_body(server: &TestServer, query: &str) -> String {
        let response = server
            .get(&format!("/events-stream{query}"))
            .admin_auth()
            .expect_success()
            .await;
        response.assert_status_ok();
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "admin stream must be Cache-Control: no-store"
        );
        response.text()
    }

    /// Count SSE event frames (`event: <TYPE>` lines) in a batch body.
    fn count_sse_events(body: &str) -> usize {
        body.lines().filter(|l| l.starts_with("event: ")).count()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_root() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);
        let response = server.get("/").expect_success().await;
        response.assert_status_ok();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_generate_signup_token_fail() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);
        // No password
        let response = server.get("/generate_signup_token").expect_failure().await;
        response.assert_status_unauthorized();

        // wrong password
        let response = server
            .get("/generate_signup_token")
            .add_header("X-Admin-Password", "wrongpassword")
            .expect_failure()
            .await;
        response.assert_status_unauthorized();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_list_signup_tokens_fail() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        let response = server.get("/signup_tokens").expect_failure().await;
        response.assert_status_unauthorized();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_event_stream_reject_unsupported_methods() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        for method in [Method::HEAD, Method::DELETE] {
            server
                .method(method.clone(), "/events-stream")
                .await
                .assert_status_unauthorized();

            let response = server.method(method, "/events-stream").admin_auth().await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()[ALLOW], "GET");
            assert!(response.as_bytes().is_empty());
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_generate_signup_token_reject_unsupported_methods() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        for method in [Method::HEAD, Method::DELETE] {
            let response = server
                .method(method, "/generate_signup_token")
                .admin_auth()
                .await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()[ALLOW], "GET, POST");
        }

        let response = server.get("/signup_tokens").admin_auth().await;
        response.assert_status_ok();
        let body: serde_json::Value = response.json();
        assert!(body["items"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_create_and_list_signup_token_success() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        let response = server
            .get("/generate_signup_token")
            .admin_auth()
            .expect_success()
            .await;
        let token = response.text();

        let response = server
            .get("/signup_tokens")
            .admin_auth()
            .expect_success()
            .await;
        response.assert_status_ok();

        let body: serde_json::Value = response.json();
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["token"], token);
        assert!(items[0]["created_at"].as_str().is_some());
        assert_eq!(items[0]["used_at"], serde_json::Value::Null);
        assert_eq!(items[0]["used_by"], serde_json::Value::Null);
        assert_eq!(body["next_cursor"], serde_json::Value::Null);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_list_signup_tokens_query_params_success() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        let token1 = SignupCode::new("0000-0000-0001".to_string()).unwrap();
        let token2 = SignupCode::new("0000-0000-0002".to_string()).unwrap();
        let token3 = SignupCode::new("0000-0000-0003".to_string()).unwrap();
        let token4 = SignupCode::new("0000-0000-0004".to_string()).unwrap();

        for token in [&token1, &token2, &token3, &token4] {
            context
                .signup_service
                .create_token_with_id(token, &UserQuota::default())
                .await
                .unwrap();
        }

        let used_by = Keypair::random().public_key();
        context
            .signup_service
            .mark_token_used(&token1, &used_by)
            .await
            .unwrap();

        // With three unused tokens, limit=1 proves the page size is applied and
        // returns the last item in the page as the cursor.
        let response = server
            .get("/signup_tokens?state=unused&limit=1")
            .admin_auth()
            .expect_success()
            .await;
        response.assert_status_ok();

        let body: serde_json::Value = response.json();
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["token"], token2.to_string());
        assert_eq!(body["next_cursor"], token2.to_string());

        // Increasing the limit changes the page size and advances the cursor.
        let response = server
            .get("/signup_tokens?state=unused&limit=2")
            .admin_auth()
            .expect_success()
            .await;
        response.assert_status_ok();

        let body: serde_json::Value = response.json();
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["token"], token2.to_string());
        assert_eq!(items[1]["token"], token3.to_string());
        assert_eq!(body["next_cursor"], token3.to_string());

        // When the limit reaches all remaining unused tokens, there is no next page.
        let response = server
            .get("/signup_tokens?state=unused&limit=3")
            .admin_auth()
            .expect_success()
            .await;
        response.assert_status_ok();

        let body: serde_json::Value = response.json();
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["token"], token2.to_string());
        assert_eq!(items[1]["token"], token3.to_string());
        assert_eq!(items[2]["token"], token4.to_string());
        assert_eq!(body["next_cursor"], serde_json::Value::Null);

        // The cursor starts after the token it names, while keeping the unused filter.
        let response = server
            .get(&format!(
                "/signup_tokens?state=unused&limit=2&cursor={token2}"
            ))
            .admin_auth()
            .expect_success()
            .await;
        response.assert_status_ok();

        let body: serde_json::Value = response.json();
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["token"], token3.to_string());
        assert_eq!(items[1]["token"], token4.to_string());
        assert_eq!(body["next_cursor"], serde_json::Value::Null);
    }

    /// A web page cannot use the admin server: every request with an `Origin`
    /// header is refused before authentication, so it gets the same answer
    /// with correct credentials as with none, and no CORS header invites the
    /// browser to go on.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_requests_with_origin_are_rejected() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);
        let pubkey = Keypair::random().public_key();
        context.user_service.create(&pubkey).await.unwrap();
        let file_url = format!("/dav/{}/pub/from-a-page.txt", pubkey.z32());
        let propfind = Method::from_bytes(b"PROPFIND").unwrap();

        let requests = [
            (Method::GET, "/dav/"),
            (propfind, "/dav/"),
            (Method::PUT, file_url.as_str()),
            (Method::DELETE, file_url.as_str()),
            (Method::GET, "/generate_signup_token"),
            (Method::POST, "/generate_signup_token"),
            (Method::GET, "/"),
            (Method::GET, "/no-such-route"),
        ];
        for (method, path) in &requests {
            let from_page = || {
                server
                    .method(method.clone(), path)
                    .add_header("Origin", "https://attacker.example")
            };
            let with_credentials = from_page()
                .add_header("Authorization", auth_header().as_str())
                .admin_auth();
            for response in [with_credentials.await, from_page().await] {
                response.assert_status_forbidden();
                assert!(
                    response
                        .maybe_header("access-control-allow-origin")
                        .is_none(),
                    "{method} {path} must not carry CORS headers"
                );
                response.assert_header(VARY, "origin");
            }
        }

        // This server's own origin, as the test client addresses it, and the
        // origin of a sandboxed page, are refused like any other.
        for origin in ["http://localhost", "null"] {
            server
                .put(&file_url)
                .add_header("Origin", origin)
                .add_header("Authorization", auth_header().as_str())
                .await
                .assert_status_forbidden();
        }

        let preflight = server
            .method(Method::OPTIONS, &file_url)
            .add_header("Origin", "https://attacker.example")
            .add_header("Access-Control-Request-Method", "PUT")
            .add_header("Access-Control-Request-Headers", "authorization")
            .await;
        preflight.assert_status_forbidden();
        assert!(preflight
            .maybe_header("access-control-allow-origin")
            .is_none());

        // The refused PUT wrote nothing. A request without `Origin` is answered,
        // and tells caches that the answer depended on the header's absence.
        let without_origin = server
            .get(&file_url)
            .add_header("Authorization", auth_header().as_str())
            .await;
        without_origin.assert_status_not_found();
        without_origin.assert_header(VARY, "origin");
    }

    fn auth_header() -> String {
        let auth = base64::engine::general_purpose::STANDARD.encode("admin:admin");
        format!("Basic {auth}")
    }

    /// PROPFIND and GET on /dav/ root should succeed.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_root_propfind_and_get() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);
        let auth_value = auth_header();

        let propfind = Method::from_bytes(b"PROPFIND").unwrap();
        let response = server
            .method(propfind, "/dav/")
            .add_header("Authorization", auth_value.as_str())
            .add_header("Depth", "1")
            .expect_success()
            .await;
        // WebDAV PROPFIND returns 207 Multi-Status on success
        response.assert_status(axum::http::StatusCode::MULTI_STATUS);

        let response = server
            .get("/dav/")
            .add_header("Authorization", auth_value.as_str())
            .expect_success()
            .await;
        response.assert_status_ok();
    }

    /// A browser must not run a user's uploaded page as a page of the admin
    /// server, so file and listing responses under /dav are sandboxed.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_responses_are_sandboxed() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);
        let pubkey = Keypair::random().public_key();
        context.user_service.create(&pubkey).await.unwrap();
        let directory_url = format!("/dav/{}/pub/", pubkey.z32());
        let page_url = format!("{directory_url}page.html");

        server
            .put(&page_url)
            .add_header("Authorization", auth_header().as_str())
            .bytes(b"<script>alert(1)</script>".to_vec().into())
            .expect_success()
            .await;

        for url in [&page_url, &directory_url] {
            let response = server
                .get(url)
                .add_header("Authorization", auth_header().as_str())
                .await;
            response.assert_status_ok();
            // Both are pages a browser would render.
            let content_type = response.header("content-type");
            assert!(content_type.to_str().unwrap().starts_with("text/html"));
            response.assert_header(CONTENT_SECURITY_POLICY, "sandbox allow-downloads");
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_options_advertises_compliance_to_file_managers() {
        // A file manager reads `DAV:` off a bare OPTIONS before it will mount
        // anything. The server's blanket CORS layer answers every OPTIONS
        // itself, so while `/dav` sat under it this header never appeared and
        // Finder and GNOME Files could not mount the admin share at all.
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        let response = server
            .method(Method::OPTIONS, "/dav/")
            .add_header("Authorization", auth_header().as_str())
            .await;
        response.assert_status_ok();
        let dav = response
            .headers()
            .get("dav")
            .expect("OPTIONS must advertise DAV compliance")
            .to_str()
            .unwrap();
        // Class 1 is WebDAV itself; class 2 is locking, which macOS insists on
        // before it will mount a share writable.
        assert!(
            dav.starts_with('1') && dav.contains('2'),
            "unexpected DAV classes: {dav}"
        );
        let allow = response
            .headers()
            .get("allow")
            .and_then(|v| v.to_str().ok())
            .expect("OPTIONS must carry Allow");
        assert!(
            allow.contains("LOCK"),
            "the operator's share takes locks: {allow}"
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_without_credentials_is_challenged() {
        // The operator's share is every drive, read-write. Nothing on it is
        // served without the admin password, and the challenge is Basic so a
        // file manager knows to ask for one.
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        for (method, header) in [
            (Method::from_bytes(b"PROPFIND").unwrap(), None),
            (Method::GET, None),
            (Method::GET, Some("Basic YWRtaW46d3Jvbmc=")), // admin:wrong
            (Method::GET, Some("Bearer admin")),
        ] {
            let mut request = server.method(method.clone(), "/dav/");
            if let Some(header) = header {
                request = request.add_header("Authorization", header);
            }
            let response = request.await;
            response.assert_status(axum::http::StatusCode::UNAUTHORIZED);
            response.assert_header("www-authenticate", "Basic");
            assert!(
                response.maybe_header("dav").is_none(),
                "{method} {header:?}: nothing about the share is disclosed"
            );
        }
    }

    /// PUT a file via WebDAV, GET it back, then DELETE it.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_put_get_delete_file() {
        use pubky_common::crypto::Keypair;

        let context = AppContext::test().await;
        let server = create_test_server(&context);
        let auth_value = auth_header();

        // Register a user so storage finalization can lock and account for the write.
        let keypair = Keypair::from_secret(&[0; 32]);
        let pubkey = keypair.public_key();
        context.user_service.create(&pubkey).await.unwrap();

        let file_content = b"hello webdav";
        let file_url = format!("/dav/{}/pub/test.txt", pubkey.z32());

        // PUT a file
        let response = server
            .put(&file_url)
            .add_header("Authorization", auth_value.as_str())
            .bytes(file_content.to_vec().into())
            .expect_success()
            .await;
        response.assert_status(axum::http::StatusCode::CREATED);

        // GET it back
        let response = server
            .get(&file_url)
            .add_header("Authorization", auth_value.as_str())
            .expect_success()
            .await;
        response.assert_status_ok();
        assert_eq!(response.as_bytes().as_ref(), file_content);

        // PROPFIND on the user's pub directory should list the file
        let propfind = Method::from_bytes(b"PROPFIND").unwrap();
        let dir_url = format!("/dav/{}/pub/", pubkey.z32());
        let response = server
            .method(propfind, &dir_url)
            .add_header("Authorization", auth_value.as_str())
            .add_header("Depth", "1")
            .expect_success()
            .await;
        response.assert_status(axum::http::StatusCode::MULTI_STATUS);
        let body = response.text();
        assert!(body.contains("test.txt"), "PROPFIND should list the file");

        // DELETE the file
        let response = server
            .delete(&file_url)
            .add_header("Authorization", auth_value.as_str())
            .expect_success()
            .await;
        response.assert_status(axum::http::StatusCode::NO_CONTENT);

        // GET should now return 404
        let response = server
            .get(&file_url)
            .add_header("Authorization", auth_value.as_str())
            .expect_failure()
            .await;
        response.assert_status(axum::http::StatusCode::NOT_FOUND);
    }

    /// A server over the filesystem backend, which has real folders and a
    /// rename of its own, with a signed-up user.
    async fn fs_server_with_user() -> (Arc<AppContext>, TestServer, PublicKey) {
        let context = AppContext::test_with_config(|config| {
            config.storage.backend = StorageConfigToml::FileSystem;
        })
        .await;
        let server = create_test_server(&context);
        let pubkey = Keypair::random().public_key();
        context.user_service.create(&pubkey).await.unwrap();
        (context, server, pubkey)
    }

    /// A WebDAV request, with the admin's credentials, for `path` in
    /// `pubkey`'s drive.
    fn dav(
        server: &TestServer,
        method: &str,
        pubkey: &PublicKey,
        path: &str,
    ) -> axum_test::TestRequest {
        server
            .method(
                Method::from_bytes(method.as_bytes()).unwrap(),
                &dav_url(pubkey, path),
            )
            .add_header("Authorization", auth_header().as_str())
    }

    fn dav_url(pubkey: &PublicKey, path: &str) -> String {
        format!("/dav/{}{path}", pubkey.z32())
    }

    /// The length the database records for the file at `path`, if it
    /// records one.
    async fn entry_length(context: &AppContext, pubkey: &PublicKey, path: &str) -> Option<u64> {
        let path = EntryPath::new(pubkey.clone(), StoragePath::new(path).unwrap());
        EntryRepository::get_by_path(&path, &mut context.sql_db.pool().into())
            .await
            .map(|entry| entry.content_length)
            .ok()
    }

    /// A file manager moves a folder with one `MOVE` and duplicates a file
    /// with one `COPY`. Both must leave the entries, and so REST and the
    /// quota, agreeing with where the bytes now are.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_move_and_copy_keep_entries_in_step() {
        let (context, server, pubkey) = fs_server_with_user().await;
        let operator = &context.file_service.opendal.admin_operator;
        for path in ["/pub/docs/a.txt", "/pub/docs/sub/b.txt"] {
            let key = format!("{}{path}", pubkey.z32());
            operator.write(&key, "hello").await.unwrap();
        }
        // A folder a file manager made and has not put anything in yet.
        dav(&server, "MKCOL", &pubkey, "/pub/docs/empty/")
            .await
            .assert_status(StatusCode::CREATED);

        dav(&server, "MOVE", &pubkey, "/pub/docs/")
            .add_header("Destination", dav_url(&pubkey, "/pub/notes/"))
            .await
            .assert_status(StatusCode::CREATED);
        dav(&server, "COPY", &pubkey, "/pub/notes/a.txt")
            .add_header("Destination", dav_url(&pubkey, "/pub/notes/c.txt"))
            .await
            .assert_status(StatusCode::CREATED);
        dav(&server, "COPY", &pubkey, "/pub/notes/sub/")
            .add_header("Destination", dav_url(&pubkey, "/pub/copied/"))
            .await
            .assert_status(StatusCode::CREATED);

        for moved_away in ["/pub/docs/a.txt", "/pub/docs/sub/b.txt"] {
            let length = entry_length(&context, &pubkey, moved_away).await;
            assert_eq!(length, None, "{moved_away}");
        }
        let files = [
            "/pub/notes/a.txt",
            "/pub/notes/sub/b.txt",
            "/pub/notes/c.txt",
            "/pub/copied/b.txt",
        ];
        for file in files {
            let length = entry_length(&context, &pubkey, file).await;
            assert_eq!(length, Some(5), "{file}");
            dav(&server, "GET", &pubkey, file)
                .await
                .assert_text("hello");
        }
        dav(&server, "PROPFIND", &pubkey, "/pub/docs/")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        dav(&server, "PROPFIND", &pubkey, "/pub/notes/empty/")
            .add_header("Depth", "0")
            .await
            .assert_status(StatusCode::MULTI_STATUS);
        let user = context.user_service.get(&pubkey).await.unwrap();
        assert_eq!(
            user.used_bytes,
            files.len() as u64 * (5 + FILE_METADATA_SIZE)
        );
    }

    /// A folder holding a file the database does not know is moved up to
    /// that file: what moved has its entry at the new path, the rest is where
    /// it was, and the client is told the move failed. Nor is a folder moved
    /// into itself.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_folder_move_that_cannot_finish_keeps_entries_in_step() {
        let (context, server, pubkey) = fs_server_with_user().await;
        let z32 = pubkey.z32();
        let operator = &context.file_service.opendal.admin_operator;
        for path in ["/pub/docs/a.txt", "/pub/docs/z.txt"] {
            operator
                .write(&format!("{z32}{path}"), "hello")
                .await
                .unwrap();
        }

        dav(&server, "MOVE", &pubkey, "/pub/docs/")
            .add_header("Destination", dav_url(&pubkey, "/pub/docs/inside/"))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        let length = entry_length(&context, &pubkey, "/pub/docs/a.txt").await;
        assert_eq!(length, Some(5));

        // Behind the layer's back, as a copy through the share once left one.
        let untracked = context
            .data_path
            .join("data/files")
            .join(format!("{z32}/pub/docs/m.txt"));
        std::fs::write(untracked, "unknown to the database").unwrap();

        let moved = dav(&server, "MOVE", &pubkey, "/pub/docs/")
            .add_header("Destination", dav_url(&pubkey, "/pub/notes/"))
            .await;

        assert!(!moved.status_code().is_success(), "{}", moved.status_code());
        dav(&server, "GET", &pubkey, "/pub/docs/m.txt")
            .await
            .assert_text("unknown to the database");
        // The backend lists in no set order, so either file may have moved
        // before the move stopped. Each is at one path, with its entry.
        for (old, new) in [
            ("/pub/docs/a.txt", "/pub/notes/a.txt"),
            ("/pub/docs/z.txt", "/pub/notes/z.txt"),
        ] {
            let moved = entry_length(&context, &pubkey, new).await.is_some();
            let stayed = entry_length(&context, &pubkey, old).await.is_some();
            assert_ne!(stayed, moved, "{old} is at one path");
            let at = if moved { new } else { old };
            dav(&server, "GET", &pubkey, at).await.assert_text("hello");
        }
    }

    /// Exceeding user quota through the admin DAV endpoint currently returns 500.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_dav_put_quota_overflow_returns_500() {
        use pubky_common::crypto::Keypair;

        let context = AppContext::test_with_config(|c| c.storage.default_quota_mb = Some(1)).await;
        let server = create_test_server(&context);
        let auth_value = auth_header();

        let keypair = Keypair::from_secret(&[0; 32]);
        let pubkey = keypair.public_key();
        context.user_service.create(&pubkey).await.unwrap();

        let pubkey = keypair.public_key().z32();
        let file1_url = format!("/dav/{pubkey}/pub/one.bin");
        let file2_url = format!("/dav/{pubkey}/pub/two.bin");
        let file_content = vec![0u8; 600_000];

        let response = server
            .put(&file1_url)
            .add_header("Authorization", auth_value.as_str())
            .bytes(file_content.clone().into())
            .expect_success()
            .await;
        response.assert_status(axum::http::StatusCode::CREATED);

        let response = server
            .put(&file2_url)
            .add_header("Authorization", auth_value.as_str())
            .bytes(file_content.into())
            .expect_failure()
            .await;
        response.assert_status(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_generate_signup_token_with_limits() {
        use crate::shared::quota::user_quota::QuotaOverride;

        let context = AppContext::test().await;
        let server = create_test_server(&context);

        // POST with custom limits: null = Default, absent = Default, value = Value(T)
        let body = serde_json::json!({
            "storage_quota_mb": 1024,
            "rate_read": "200mb/m"
        });
        let response = server
            .post("/generate_signup_token")
            .admin_auth()
            .content_type("application/json")
            .bytes(serde_json::to_vec(&body).unwrap().into())
            .expect_success()
            .await;
        response.assert_status_ok();

        // Verify the code was created with custom limits
        let token_str = response.text();
        let code_id = SignupCode::new(token_str).unwrap();
        let code = context.signup_service.get_token(&code_id).await.unwrap();
        let limits = code.quota();
        assert_eq!(limits.storage_quota_mb, QuotaOverride::Value(1024));
        assert_eq!(limits.rate_read, QuotaOverride::Value(bw("200mb/m")));
        assert_eq!(limits.rate_write, QuotaOverride::Default);
    }

    /// The stream rejects unauthenticated and malformed requests.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_stream_rejects_unauthorized_and_invalid() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        // Missing password → 401 (the stream lives behind AdminAuthLayer).
        let response = server.get("/events-stream").expect_failure().await;
        response.assert_status_unauthorized();

        // Wrong password → 401.
        let response = server
            .get("/events-stream")
            .add_header("X-Admin-Password", "wrongpassword")
            .expect_failure()
            .await;
        response.assert_status_unauthorized();

        // The malformed-request cases all 400 with a valid password.
        for query in [
            "?cursor=notanumber",
            "?live=true&reverse=true",
            "?limit=abc",
            "?limit=0",
        ] {
            let response = server
                .get(&format!("/events-stream{query}"))
                .admin_auth()
                .expect_failure()
                .await;
            response.assert_status_bad_request();
        }
    }

    /// A history query that fails must not end the response as if the feed had
    /// run out. The connection is dropped instead, before or after the status
    /// line depending on how far the response had got, so the client's request
    /// or body read fails.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_stream_drops_the_connection_when_the_history_query_fails() {
        let context = Arc::new(AppContext::test().await);
        let server = AdminServer::start(Arc::clone(&context)).await.unwrap();
        context.sql_db.pool().close().await;

        let request = reqwest::Client::new()
            .get(format!("http://{}/events-stream", server.listen_socket()))
            .header("X-Admin-Password", &server.password);
        let body = async { request.send().await?.text().await }.await;
        assert!(body.is_err(), "the stream ended cleanly: {body:?}");
    }

    /// Batch mode returns every event — public and private — with `limit` enforced and the
    /// SSE framing/no-store header the client expects. Empty DB yields an empty body.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_stream_returns_all_events() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        // Empty stream: 200, no-store (asserted in helper), no event frames.
        assert_eq!(count_sse_events(&admin_stream_body(&server, "").await), 0);

        // ids 1=/pub/a.txt, 2=/priv/app/secret.txt in this fresh DB.
        let pubkey = seed_put_events(&context, &["/pub/a.txt", "/priv/app/secret.txt"]).await;

        // Full firehose: both visibilities present, framed as PUT events.
        let body = admin_stream_body(&server, "").await;
        assert_eq!(count_sse_events(&body), 2);
        assert!(
            body.contains(&format!("pubky://{}/pub/a.txt", pubkey.z32())),
            "stream should include the public event: {body}"
        );
        assert!(
            body.contains(&format!("pubky://{}/priv/app/secret.txt", pubkey.z32())),
            "stream should include the private event: {body}"
        );
        assert!(body.contains("event: PUT"), "expected SSE framing: {body}");
        assert!(body.contains("cursor: "), "expected cursor lines: {body}");

        // `limit=1` stops after the first event (the public one).
        let body = admin_stream_body(&server, "?limit=1").await;
        assert_eq!(count_sse_events(&body), 1);
        assert!(body.contains(&format!("pubky://{}/pub/a.txt", pubkey.z32())));
        assert!(!body.contains("/priv/app/secret.txt"));
    }

    /// `user=` is an optional filter: it restricts the stream to the named users.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_stream_user_filter() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        let alice = seed_put_events(&context, &["/pub/alice.txt"]).await;
        let bob = seed_put_events(&context, &["/pub/bob.txt"]).await;

        // No filter → both users' events.
        let body = admin_stream_body(&server, "").await;
        assert_eq!(count_sse_events(&body), 2);

        // Filter to alice → only alice's event.
        let body = admin_stream_body(&server, &format!("?user={}", alice.z32())).await;
        assert_eq!(count_sse_events(&body), 1);
        assert!(body.contains(&format!("pubky://{}/pub/alice.txt", alice.z32())));
        assert!(!body.contains(&format!("pubky://{}/pub/bob.txt", bob.z32())));
    }

    /// Repeated `path=` unions the filters (file-vs-directory matching).
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_stream_repeated_path_filter() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        let pubkey = seed_put_events(&context, &["/pub/a.txt", "/pub/b.txt", "/priv/x.txt"]).await;

        // Exact file `/pub/a.txt` OR the `/priv/` subtree — not the sibling `/pub/b.txt`.
        let body = admin_stream_body(&server, "?path=/pub/a.txt&path=/priv/").await;
        assert_eq!(count_sse_events(&body), 2);
        assert!(body.contains(&format!("pubky://{}/pub/a.txt", pubkey.z32())));
        assert!(body.contains(&format!("pubky://{}/priv/x.txt", pubkey.z32())));
        assert!(
            !body.contains("/pub/b.txt"),
            "sibling file must be excluded: {body}"
        );
    }

    /// A single global `cursor=` resumes after the given event id.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_stream_cursor_resume() {
        let context = AppContext::test().await;
        let server = create_test_server(&context);

        // ids 1,2,3 in this fresh DB.
        let pubkey = seed_put_events(&context, &["/pub/a.txt", "/pub/b.txt", "/pub/c.txt"]).await;

        // Resume after cursor 1 → only the later two events.
        let body = admin_stream_body(&server, "?cursor=1").await;
        assert_eq!(count_sse_events(&body), 2);
        assert!(
            !body.contains("/pub/a.txt"),
            "cursor=1 must skip the first event: {body}"
        );
        assert!(body.contains(&format!("pubky://{}/pub/b.txt", pubkey.z32())));
        assert!(body.contains(&format!("pubky://{}/pub/c.txt", pubkey.z32())));
    }
}
