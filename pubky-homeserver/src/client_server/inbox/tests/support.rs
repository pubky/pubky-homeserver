//! The client server's full router on a test homeserver, called in process,
//! with credentials signed the way the SDK signs them.

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use pubky_common::{
    auth::{
        custom_pop::CUSTOM_POP_JWS_TYP,
        grant::GrantClaims,
        jws::{sign_jws, ClientId, GrantId, PopNonce, GRANT_JWS_TYP, POP_JWS_TYP},
        pop::PopProofClaims,
    },
    capabilities::Capability,
    crypto::{Keypair, PublicKey},
};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::{
    client_server::{client_identity::with_http_header_identity, create_app, AppState},
    AppContext, ConfigToml, InboxToml,
};

/// The header that names each test request's client IP, as a trusted proxy
/// would.
const CLIENT_IP_HEADER: &str = "x-test-client-ip";

/// The client IP of requests that don't choose one.
pub(super) const DEFAULT_CLIENT_IP: &str = "203.0.113.1";

pub(super) fn now_unix() -> u64 {
    time::OffsetDateTime::now_utc().unix_timestamp() as u64
}

/// A homeserver with the inbox enabled, and its client router.
pub(super) struct TestApp {
    pub context: Arc<AppContext>,
    router: Router,
    /// Cancelling it simulates the client server shutting down.
    pub shutdown: tokio_util::sync::CancellationToken,
}

pub(super) struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl TestResponse {
    pub fn error_code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or_default()
    }

    pub fn retry_after(&self) -> u64 {
        self.headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    }
}

/// Waits until the inbox of `context`, if it runs, has counted its pending
/// pings. The count runs in the background after the start, and a ping sent
/// while it runs could be counted twice or not at all.
async fn wait_for_the_first_count(context: &AppContext) {
    let Some(inbox) = &context.inbox else {
        return;
    };
    let counted = async {
        while !inbox.capacity.total().has_counted() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), counted)
        .await
        .expect("the inbox counts its pending pings soon after it starts");
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_inbox_config(|_| {}).await
    }

    /// An app whose `[inbox]` settings `configure` changes.
    pub async fn with_inbox_config(configure: impl FnOnce(&mut InboxToml)) -> Self {
        Self::with_config(|config| configure(&mut config.inbox)).await
    }

    /// An app whose configuration `configure` changes. It starts without
    /// `drive.rate_limits`.
    pub async fn with_config(configure: impl FnOnce(&mut ConfigToml)) -> Self {
        let context = AppContext::test_with_config(|config: &mut ConfigToml| {
            // The default /account and /signup_tokens limits don't concern the inbox.
            config.drive.rate_limits.clear();
            configure(config);
        })
        .await;
        wait_for_the_first_count(&context).await;
        Self::with_context(context)
    }

    pub fn with_context(context: Arc<AppContext>) -> Self {
        let state = AppState::new(Arc::clone(&context));
        let shutdown = state.shutdown.clone();
        let router = with_http_header_identity(create_app(state).unwrap(), CLIENT_IP_HEADER)
            .expect("a valid header name");
        Self {
            context,
            router,
            shutdown,
        }
    }

    pub fn homeserver(&self) -> PublicKey {
        self.context.keypair.public_key()
    }

    /// Sends a request from `client_ip`, with a bearer token if given and a
    /// JSON body if given.
    pub async fn request_from(
        &self,
        client_ip: &str,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(CLIENT_IP_HEADER, client_ip);
        if let Some(bearer) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        let request = match body {
            Some(body) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        };
        self.send(request.unwrap()).await
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> TestResponse {
        self.request_from(DEFAULT_CLIENT_IP, method, path, bearer, body)
            .await
    }

    pub async fn send(&self, request: Request<Body>) -> TestResponse {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        TestResponse {
            status,
            headers,
            body,
        }
    }

    /// Creates a user of this homeserver, signs them in with a root grant
    /// session, as an app would, and creates their inbox [`DEFAULT_INBOX`].
    pub async fn sign_up_recipient(&self) -> TestRecipient {
        let root = Keypair::random();
        self.context
            .user_service
            .create(&root.public_key())
            .await
            .unwrap();
        let grant_token = self.grant_session(&root).await;
        let recipient = TestRecipient { root, grant_token };
        self.create_inbox(&recipient, &inbox_path(DEFAULT_INBOX))
            .await;
        recipient
    }

    /// Creates the inbox at `marker_path` by writing its `.inbox` file, as the
    /// recipient's app does.
    pub async fn create_inbox(&self, recipient: &TestRecipient, marker_path: &str) {
        let response = self
            .storage(recipient, Method::PUT, marker_path, Body::empty())
            .await;
        assert!(response.status.is_success(), "{}", response.body);
    }

    /// Deletes the inbox at `marker_path` by deleting its `.inbox` file.
    pub async fn delete_inbox(&self, recipient: &TestRecipient, marker_path: &str) {
        let response = self
            .storage(recipient, Method::DELETE, marker_path, Body::empty())
            .await;
        assert!(response.status.is_success(), "{}", response.body);
    }

    async fn storage(
        &self,
        recipient: &TestRecipient,
        method: Method,
        path: &str,
        body: Body,
    ) -> TestResponse {
        let request = Request::builder()
            .method(method)
            .uri(format!("/storage/{}{path}", recipient.identity()))
            .header(CLIENT_IP_HEADER, DEFAULT_CLIENT_IP)
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", recipient.grant_token),
            )
            .body(body)
            .unwrap();
        self.send(request).await
    }

    /// Creates a root grant session for an existing user and returns its bearer.
    pub async fn grant_session(&self, root: &Keypair) -> String {
        self.grant_session_with(root, vec![Capability::root()])
            .await
    }

    /// Creates a grant session with `caps` for an existing user, as an app
    /// with those capabilities would, and returns its bearer.
    pub async fn grant_session_with(&self, root: &Keypair, caps: Vec<Capability>) -> String {
        let client = Keypair::random();
        let now = now_unix();
        let grant = GrantClaims {
            iss: root.public_key(),
            client_id: ClientId::new("inbox.test").unwrap(),
            caps,
            cnf: client.public_key(),
            jti: GrantId::generate(),
            iat: now - 60,
            exp: now + 3600,
        };
        let pop = PopProofClaims {
            aud: self.homeserver(),
            gid: grant.jti.clone(),
            nonce: PopNonce::generate(),
            iat: now,
        };
        let body = json!({
            "grant": sign_jws(root, GRANT_JWS_TYP, &grant),
            "pop": sign_jws(&client, POP_JWS_TYP, &pop),
        });
        let response = self
            .request(Method::POST, "/auth/grant/session", None, Some(&body))
            .await;
        assert!(response.status.is_success(), "{}", response.body);
        response.body["token"].as_str().unwrap().to_owned()
    }

    /// Sends `ping`, signed by `sender` now, from the default client IP.
    pub async fn send_ping(&self, sender: &TestSender, ping: &Value) -> TestResponse {
        self.send_ping_from(DEFAULT_CLIENT_IP, sender, ping).await
    }

    pub async fn send_ping_from(
        &self,
        client_ip: &str,
        sender: &TestSender,
        ping: &Value,
    ) -> TestResponse {
        let request = sender.send_request(&self.homeserver(), ping);
        self.post_send_request_from(client_ip, &request).await
    }

    /// Posts a prepared send request, valid or not, from the default client IP.
    pub async fn post_send_request(&self, request: &Value) -> TestResponse {
        self.post_send_request_from(DEFAULT_CLIENT_IP, request)
            .await
    }

    pub async fn post_send_request_from(&self, client_ip: &str, request: &Value) -> TestResponse {
        self.request_from(client_ip, Method::POST, "/inbox/pings", None, Some(request))
            .await
    }

    /// Fetches from the [`DEFAULT_INBOX`] with the other `parameters` of the
    /// query, for example `wait=5&limit=1`, or none.
    pub async fn fetch(&self, grant_token: &str, parameters: &str) -> TestResponse {
        self.fetch_path(grant_token, &inbox_path(DEFAULT_INBOX), parameters)
            .await
    }

    /// Fetches from the inbox whose `.inbox` file is at `marker_path`, with
    /// the other `parameters` of the query.
    pub async fn fetch_path(
        &self,
        grant_token: &str,
        marker_path: &str,
        parameters: &str,
    ) -> TestResponse {
        self.request(
            Method::GET,
            &format!("/inbox/pings?path={marker_path}&{parameters}"),
            Some(grant_token),
            None,
        )
        .await
    }

    /// The pending pings in the recipient's [`DEFAULT_INBOX`], fetched at
    /// once.
    pub async fn pending(&self, recipient: &TestRecipient) -> Vec<Value> {
        let response = self.fetch(&recipient.grant_token, "").await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        response.body["pings"].as_array().unwrap().clone()
    }

    pub async fn acknowledge(&self, grant_token: &str, pings: &[Value]) -> TestResponse {
        let entries: Vec<Value> = pings
            .iter()
            .map(|ping| {
                json!({
                    "sender": ping["sender"],
                    "path": ping["path"],
                    "revision": ping["revision"],
                })
            })
            .collect();
        self.request(
            Method::POST,
            "/inbox/pings/ack",
            Some(grant_token),
            Some(&json!({ "pings": entries })),
        )
        .await
    }

    /// Stores a ping in `recipient`'s [`DEFAULT_INBOX`] without notifying
    /// anyone, as if its notification had been lost.
    pub async fn store_ping_without_notification(&self, recipient: &TestRecipient) {
        sqlx::query(
            "INSERT INTO inbox_pings (sender_pubky, recipient_pubky, path, revision,
                                      received_at, expires_at,
                                      origin_network_hash, origin_site_hash)
             VALUES ($1, $2, $3, gen_random_uuid(), now(), now() + interval '1 hour',
                     decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
        )
        .bind(Keypair::random().public_key().z32())
        .bind(recipient.identity())
        .bind(inbox_path(DEFAULT_INBOX))
        .execute(self.context.sql_db.pool())
        .await
        .unwrap();
    }

    pub async fn count_rows(&self, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(self.context.sql_db.pool())
            .await
            .unwrap()
    }
}

/// A user of this homeserver, signed in with a grant session.
pub(super) struct TestRecipient {
    pub root: Keypair,
    pub grant_token: String,
}

impl TestRecipient {
    pub fn identity(&self) -> String {
        self.root.public_key().z32()
    }
}

/// A sender: a user's root key, an app's client key, and the grant binding
/// them. Senders don't need an account on the recipient's homeserver: they
/// sign each ping.
pub(super) struct TestSender {
    pub root: Keypair,
    pub client: Keypair,
    pub id: GrantId,
    pub jws: String,
}

impl TestSender {
    /// A root grant issued a minute ago that expires in an hour.
    pub fn new() -> Self {
        Self::with_capabilities(vec![Capability::root()])
    }

    /// A grant with `caps` issued a minute ago that expires in an hour.
    pub fn with_capabilities(caps: Vec<Capability>) -> Self {
        let now = now_unix();
        Self::sign(caps, now - 60, now + 3600)
    }

    pub fn valid_between(issued_at: u64, expires_at: u64) -> Self {
        Self::sign(vec![Capability::root()], issued_at, expires_at)
    }

    fn sign(caps: Vec<Capability>, issued_at: u64, expires_at: u64) -> Self {
        let root = Keypair::random();
        let client = Keypair::random();
        let id = GrantId::generate();
        let claims = GrantClaims {
            iss: root.public_key(),
            client_id: ClientId::new("sender.test").unwrap(),
            caps,
            cnf: client.public_key(),
            jti: id.clone(),
            iat: issued_at,
            exp: expires_at,
        };
        let jws = claims.sign(&root, GRANT_JWS_TYP);
        Self {
            root,
            client,
            id,
            jws,
        }
    }

    pub fn identity(&self) -> String {
        self.root.public_key().z32()
    }

    /// A valid request that sends `ping` to `homeserver`'s inbox, signed now.
    pub fn send_request(&self, homeserver: &PublicKey, ping: &Value) -> Value {
        self.send_request_with(&ping_proof_data(homeserver, ping), now_unix())
    }

    /// A send request whose proof signs `data` at `issued_at`.
    pub fn send_request_with(&self, data: &Value, issued_at: u64) -> Value {
        let proof = self.sign_proof(&self.client, data, issued_at);
        json!({ "grant": self.jws, "pop": proof })
    }

    /// Signs a custom proof for this grant with any key, using a fresh nonce.
    pub fn sign_proof(&self, signer: &Keypair, data: &Value, issued_at: u64) -> String {
        let claims = json!({
            "gid": self.id.as_str(),
            "iat": issued_at,
            "nonce": PopNonce::generate().as_str(),
            "data": data,
        });
        sign_jws(signer, CUSTOM_POP_JWS_TYP, &claims)
    }
}

/// The proof data a correctly configured client signs to send `ping` to
/// `homeserver`'s inbox.
pub(super) fn ping_proof_data(homeserver: &PublicKey, ping: &Value) -> Value {
    json!({ "type": "pubky-inbox-ping-v1", "audience": homeserver.z32(), "ping": ping })
}

/// The app directory the tests' inboxes are in.
pub(super) const APP_DIRECTORY: &str = "/pub/test.app/";

/// The inbox [`TestApp::sign_up_recipient`] creates.
pub(super) const DEFAULT_INBOX: &str = "s1";

/// The marker path of the inbox `name` in [`APP_DIRECTORY`].
pub(super) fn inbox_path(name: &str) -> String {
    format!("{APP_DIRECTORY}{name}/.inbox")
}

/// A ping to `recipient`'s inbox `name` in [`APP_DIRECTORY`].
pub(super) fn ping(recipient: &TestRecipient, name: &str, payload: &str) -> Value {
    json!({
        "path": inbox_path(name),
        "recipient": recipient.identity(),
        "payload": payload,
    })
}
