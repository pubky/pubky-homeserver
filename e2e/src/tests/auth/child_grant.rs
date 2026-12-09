//! End-to-end coverage for parent/child grants over HTTP.
//!
//! These tests sign the chain themselves and call the homeserver API directly, so
//! they can reach cases the SDK refuses to produce. See `parent_grant` for the SDK's
//! parent-grant holder.

use super::*;
use pubky_testnet::pubky_common::auth::{
    grant::{
        ChildGrantClaims, GrantClaims, MAX_ACTIVE_CHILDREN_PER_PARENT, MAX_GRANT_CAPABILITIES_LEN,
        MAX_PARENT_GRANT_LIFETIME_SECS,
    },
    grant_session_responses::{GrantKind, GrantSessionResponse},
    jws::{
        sign_jws, GrantId, PopNonce, CHILD_GRANT_JWS_TYP, PARENT_GRANT_JWS_TYP, POP_JWS_TYP,
        RECONNECT_JWS_TYP,
    },
    pop::{PopProofClaims, ReconnectProofClaims},
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

const CHAT: &str = "chat";
const SHOP: &str = "https://shop.example/auth/callback";

/// A signed-up user with a parent grant held by the parent app.
pub(in crate::tests) struct ParentGrant {
    pub signer: pubky_testnet::pubky::PubkySigner,
    client: PubkyHttpClient,
    base_url: String,
    homeserver: PublicKey,
    user: Keypair,
    parent_key: Keypair,
    pub parent: GrantClaims,
}

/// A child grant with the app key that holds it.
pub(in crate::tests) struct App {
    key: Keypair,
    pub child: ChildGrantClaims,
}

impl ParentGrant {
    pub async fn new(testnet: &EphemeralTestnet) -> Self {
        let server = testnet.homeserver_app();
        let pubky = testnet.sdk().unwrap();
        let user = Keypair::random();
        let signer = pubky.signer(user.clone());
        signer.signup(&server.public_key(), None).await.unwrap();
        let parent_key = Keypair::random();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let parent = GrantClaims {
            iss: user.public_key(),
            client_id: ClientId::new("https://parent.example/auth/callback").unwrap(),
            caps: vec!["/pub/:rwe".parse().unwrap(), "/priv/:rwe".parse().unwrap()],
            cnf: parent_key.public_key(),
            jti: GrantId::generate(),
            iat: now,
            exp: now + 7200,
        };
        Self {
            signer,
            client: pubky.client().clone(),
            base_url: server.icann_http_url().to_string(),
            homeserver: server.public_key(),
            user,
            parent_key,
            parent,
        }
    }

    pub fn app(&self, client_id: &str, caps: &str) -> App {
        let key = Keypair::random();
        let child = ChildGrantClaims {
            grant: GrantClaims {
                iss: self.user.public_key(),
                client_id: ClientId::new(client_id).unwrap(),
                caps: caps.parse::<Capabilities>().unwrap().to_vec(),
                cnf: key.public_key(),
                jti: GrantId::generate(),
                iat: self.parent.iat,
                exp: self.parent.exp,
            },
            parent_jti: self.parent.jti.clone(),
        };
        App { key, child }
    }

    fn parent_jws(&self) -> String {
        sign_jws(&self.user, PARENT_GRANT_JWS_TYP, &self.parent)
    }

    fn child_jws(&self, app: &App) -> String {
        sign_jws(&self.parent_key, CHILD_GRANT_JWS_TYP, &app.child)
    }

    fn pop_claims(&self, grant_id: &GrantId) -> PopProofClaims {
        PopProofClaims {
            aud: self.homeserver.clone(),
            gid: grant_id.clone(),
            nonce: PopNonce::generate(),
            iat: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }

    fn pop(&self, key: &Keypair, grant_id: &GrantId) -> String {
        sign_jws(key, POP_JWS_TYP, &self.pop_claims(grant_id))
    }

    fn chain_body(&self, app: &App) -> serde_json::Value {
        json!({
            "parent": self.parent_jws(),
            "grant": self.child_jws(app),
            "pop": self.pop(&app.key, &app.child.grant.jti),
        })
    }

    async fn post(&self, path: &str, body: &serde_json::Value) -> reqwest::Response {
        self.client
            .request(Method::POST, &format!("{}{path}", self.base_url))
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn exchange_status(&self, app: &App) -> StatusCode {
        self.post("auth/grant/session", &self.chain_body(app))
            .await
            .status()
    }

    /// Exchange a valid chain for a session.
    pub async fn exchange(&self, app: &App) -> GrantSessionResponse {
        let response = self.post("auth/grant/session", &self.chain_body(app)).await;
        assert_eq!(response.status(), StatusCode::OK);
        response.json().await.unwrap()
    }

    /// Revoke the parent and all its children with the parent's key.
    pub async fn parent_signout(&self) -> Result<(), String> {
        let body = json!({
            "grant": self.parent_jws(),
            "pop": self.pop(&self.parent_key, &self.parent.jti),
        });
        let response = self.delete_session(&body).await;
        match response.status() {
            StatusCode::OK => Ok(()),
            status => Err(status.to_string()),
        }
    }

    async fn delete_session(&self, body: &serde_json::Value) -> reqwest::Response {
        self.client
            .request(
                Method::DELETE,
                &format!("{}auth/grant/session", self.base_url),
            )
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn reconnect_status(&self, client_id: &str) -> StatusCode {
        let proof = ReconnectProofClaims {
            pop: self.pop_claims(&self.parent.jti),
            client_id: ClientId::new(client_id).unwrap(),
        };
        let body = json!({
            "parent": self.parent_jws(),
            "proof": sign_jws(&self.parent_key, RECONNECT_JWS_TYP, &proof),
        });
        self.post("auth/grant/reconnect", &body).await.status()
    }

    async fn storage_status(&self, method: Method, path: &str, bearer: &str) -> StatusCode {
        let url = format!(
            "{}storage/{}{path}",
            self.base_url,
            self.user.public_key().z32()
        );
        self.client
            .request(method, &url)
            .bearer_auth(bearer)
            .body(vec![1])
            .send()
            .await
            .unwrap()
            .status()
    }
}

#[tokio::test]
#[pubky_testnet::test]
async fn child_session_is_limited_to_the_childs_capabilities() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let app = d.app(CHAT, "/pub/chat/:rw,/priv/chat/keys/:e");

    let session = d.exchange(&app).await;
    assert_eq!(session.session.client_id.as_str(), CHAT);
    assert_eq!(session.session.grant_id, app.child.grant.jti);
    let bearer = &session.token;

    let put = |path| d.storage_status(Method::PUT, path, bearer);
    assert_eq!(put("/pub/chat/message").await, StatusCode::CREATED);
    assert_eq!(put("/pub/other/message").await, StatusCode::FORBIDDEN);
    // `e` is for encryption keys and gives no storage access.
    assert_eq!(put("/priv/chat/keys/message").await, StatusCode::FORBIDDEN);

    // A delegated session can't manage grants.
    let sessions = d
        .client
        .request(Method::GET, &format!("{}auth/grant/sessions", d.base_url))
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(sessions.status(), StatusCode::FORBIDDEN);

    let info = d
        .client
        .request(Method::GET, &format!("{}auth/grant/session", d.base_url))
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), StatusCode::OK);
}

#[tokio::test]
#[pubky_testnet::test]
async fn rejected_chains_return_their_documented_statuses() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let app = d.app(CHAT, "/priv/chat/:rw");

    // Signature errors take precedence over type errors.
    let stranger = Keypair::random();
    for (signer, typ, expected) in [
        (&stranger, CHILD_GRANT_JWS_TYP, StatusCode::UNAUTHORIZED),
        (&stranger, PARENT_GRANT_JWS_TYP, StatusCode::UNAUTHORIZED),
        (&d.parent_key, PARENT_GRANT_JWS_TYP, StatusCode::BAD_REQUEST),
    ] {
        let mut body = d.chain_body(&app);
        body["grant"] = json!(sign_jws(signer, typ, &app.child));
        let response = d.post("auth/grant/session", &body).await;
        assert_eq!(response.status(), expected);
    }

    // A wrong parent reference.
    let mut other_parent = d.app(CHAT, "/priv/chat/:rw");
    other_parent.child.parent_jti = GrantId::generate();
    assert_eq!(
        d.exchange_status(&other_parent).await,
        StatusCode::BAD_REQUEST
    );

    // Rights beyond the parent's ceiling.
    assert_eq!(
        d.exchange_status(&d.app(CHAT, "/:rw")).await,
        StatusCode::FORBIDDEN
    );

    // A parent can't be exchanged for storage access.
    let parent_only = json!({
        "grant": d.parent_jws(),
        "pop": d.pop(&d.parent_key, &d.parent.jti),
    });
    assert_eq!(
        d.post("auth/grant/session", &parent_only).await.status(),
        StatusCode::BAD_REQUEST
    );

    // A changed child under an ID that is already recorded.
    let active = d.exchange(&app).await;
    let mut changed = d.app(CHAT, "/priv/chat/:r");
    changed.child.grant.jti = app.child.grant.jti.clone();
    assert_eq!(d.exchange_status(&changed).await, StatusCode::FORBIDDEN);
    assert_eq!(
        d.delete_session(&d.chain_body(&changed)).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        d.storage_status(Method::PUT, "/priv/chat/after-signout", &active.token)
            .await,
        StatusCode::CREATED
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn overlong_parents_cannot_exchange_or_reconnect_but_can_sign_out() {
    let testnet = build_full_testnet().await;
    let mut d = ParentGrant::new(&testnet).await;
    d.parent.exp = d.parent.iat + 2 * 365 * 24 * 3600 + 1;
    let mut app = d.app(CHAT, "/priv/chat/:rw");
    app.child.grant.exp = app.child.grant.iat + 3600;

    let refusal = d.post("auth/grant/session", &d.chain_body(&app)).await;
    assert_eq!(refusal.status(), StatusCode::BAD_REQUEST);
    assert!(refusal.headers().get("Retry-After").is_none());
    assert!(refusal
        .text()
        .await
        .unwrap()
        .contains("request a new parent grant"));
    assert_eq!(d.reconnect_status(CHAT).await, StatusCode::BAD_REQUEST);

    let response = d.delete_session(&d.chain_body(&app)).await;
    assert_eq!(response.status(), StatusCode::OK);
    d.parent_signout().await.unwrap();
}

/// Distinct capabilities under `scope`, one per entry.
fn many_caps(scope: &str, count: usize) -> String {
    (0..count)
        .map(|i| format!("{scope}{i:05}/:r"))
        .collect::<Vec<_>>()
        .join(",")
}

#[tokio::test]
#[pubky_testnet::test]
async fn clock_ahead_parent_reports_when_its_expiry_will_be_accepted() {
    let testnet = build_full_testnet().await;
    let mut d = ParentGrant::new(&testnet).await;
    d.parent.iat += 7200;
    d.parent.exp = d.parent.iat + MAX_PARENT_GRANT_LIFETIME_SECS;
    let app = d.app(CHAT, "/priv/chat/:rw");
    let refusal = d.post("auth/grant/session", &d.chain_body(&app)).await;
    assert_eq!(refusal.status(), StatusCode::BAD_REQUEST);
    let wait: u64 = refusal.headers()["Retry-After"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=3600).contains(&wait));
    assert!(refusal
        .text()
        .await
        .unwrap()
        .contains(&format!("retry in {wait} seconds")));
}

#[tokio::test]
#[pubky_testnet::test]
async fn empty_or_oversized_capability_lists_cannot_exchange_or_reconnect_but_can_sign_out() {
    let testnet = build_full_testnet().await;
    let oversized_parent = many_caps("/pub/", 400);

    // A child naming nothing or too much under a usable parent.
    let d = ParentGrant::new(&testnet).await;
    for caps in ["", &many_caps("/priv/chat/", 20_000)] {
        let app = d.app(CHAT, caps);
        assert_eq!(d.exchange_status(&app).await, StatusCode::BAD_REQUEST);
        let response = d.delete_session(&d.chain_body(&app)).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    // A parent naming nothing or too much.
    for caps in ["", oversized_parent.as_str()] {
        let mut d = ParentGrant::new(&testnet).await;
        d.parent.caps = caps.parse::<Capabilities>().unwrap().to_vec();
        let app = d.app(CHAT, caps.split(',').next().unwrap());
        assert_eq!(d.exchange_status(&app).await, StatusCode::BAD_REQUEST);
        assert_eq!(d.reconnect_status(CHAT).await, StatusCode::BAD_REQUEST);
        let response = d.delete_session(&d.chain_body(&app)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let root = d
            .signer
            .signin(ClientId::new("root.test").unwrap())
            .await
            .unwrap();
        let listed = GrantManager::new(&root).list().await.unwrap();
        assert!(listed
            .iter()
            .all(|g| g.grant_id != d.parent.jti && g.grant_id != app.child.grant.jti));
        d.parent_signout().await.unwrap();
    }

    // The usable parent also stays unregistered until an app signs in.
    let root = d
        .signer
        .signin(ClientId::new("root.test").unwrap())
        .await
        .unwrap();
    let grants = GrantManager::new(&root).list().await.unwrap();
    assert!(grants
        .iter()
        .all(|grant| grant.capabilities.len() <= MAX_GRANT_CAPABILITIES_LEN));
    assert!(grants.iter().all(|g| g.grant_id != d.parent.jti));
}

#[tokio::test]
#[pubky_testnet::test]
async fn grant_manager_lists_multiple_parents_at_the_documented_limits() {
    let testnet = build_full_testnet().await;
    let mut d = ParentGrant::new(&testnet).await;
    let root = d
        .signer
        .signin(ClientId::new("root.test").unwrap())
        .await
        .unwrap();
    let caps = (0..16)
        .map(|i| {
            let name = "a".repeat(if i == 15 { 246 } else { 245 });
            format!("/pub/{i:02}{name}/:r")
        })
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(caps.len(), MAX_GRANT_CAPABILITIES_LEN);
    let mut expected = BTreeSet::from([root.as_grant().unwrap().grant_id().await.to_string()]);
    for _ in 0..4 {
        d.parent.jti = GrantId::generate();
        expected.insert(d.parent.jti.to_string());
        for i in 0..MAX_ACTIVE_CHILDREN_PER_PARENT {
            let app = d.app(&format!("app-{i}"), &caps);
            d.exchange(&app).await;
            expected.insert(app.child.grant.jti.to_string());
        }
    }
    let listed = GrantManager::new(&root).list().await.unwrap();
    assert!(serde_json::to_vec(&listed).unwrap().len() > 1024 * 1024);
    assert_eq!(
        listed
            .iter()
            .map(|g| g.grant_id.to_string())
            .collect::<Vec<_>>(),
        expected.into_iter().collect::<Vec<_>>()
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn signup_accepts_direct_grants_only() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let app = d.app(CHAT, "/priv/chat/:rw");

    assert_eq!(
        d.post("auth/grant/signup", &d.chain_body(&app))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn info_advertises_grant_delegation() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;

    let info: serde_json::Value = d
        .client
        .request(Method::GET, &format!("{}info", d.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(info["features"]
        .as_array()
        .unwrap()
        .contains(&json!("grant-delegation")));
}

#[tokio::test]
#[pubky_testnet::test]
async fn listing_groups_children_under_their_parent_and_direct_grants_stay_direct() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let root = d
        .signer
        .signin(ClientId::new("root.test").unwrap())
        .await
        .unwrap();
    let app = d.app(CHAT, "/priv/chat/:rw");
    d.exchange(&app).await;

    let grants = GrantManager::new(&root).list().await.unwrap();
    assert_eq!(grants.len(), 3);
    let find = |id: &GrantId| grants.iter().find(|grant| &grant.grant_id == id).unwrap();
    let root_id = root.as_grant().unwrap().grant_id().await;
    assert_eq!(find(&root_id).kind, GrantKind::Direct);
    assert_eq!(find(&root_id).parent_id, None);
    assert_eq!(find(&d.parent.jti).kind, GrantKind::Parent);
    assert_eq!(find(&d.parent.jti).parent_id, None);
    let child = find(&app.child.grant.jti);
    assert_eq!(child.kind, GrantKind::Child);
    assert_eq!(child.parent_id.as_ref(), Some(&d.parent.jti));
    assert_eq!(child.client_id, CHAT);

    d.parent_signout().await.unwrap();

    let grants = GrantManager::new(&root).list().await.unwrap();
    assert_eq!(
        grants.iter().map(|g| &g.grant_id).collect::<Vec<_>>(),
        vec![&root_id]
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn deliberate_revocation_blocks_the_app_until_it_is_reconnected() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let root = d
        .signer
        .signin(ClientId::new("root.test").unwrap())
        .await
        .unwrap();
    let (chat, shop) = (d.app(CHAT, "/pub/chat/:rw"), d.app(SHOP, "/pub/shop/:rw"));
    let chat_session = d.exchange(&chat).await;
    let shop_session = d.exchange(&shop).await;

    GrantManager::new(&root)
        .revoke(&chat.child.grant.jti)
        .await
        .unwrap();

    assert_eq!(
        d.storage_status(Method::PUT, "/pub/chat/a", &chat_session.token)
            .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        d.storage_status(Method::PUT, "/pub/shop/a", &shop_session.token)
            .await,
        StatusCode::CREATED
    );
    let fresh = d.app(CHAT, "/pub/chat/:rw");
    assert_eq!(d.exchange_status(&fresh).await, StatusCode::FORBIDDEN);

    assert_eq!(d.reconnect_status(CHAT).await, StatusCode::NO_CONTENT);

    assert_eq!(d.exchange_status(&chat).await, StatusCode::UNAUTHORIZED);
    let fresh_session = d.exchange(&fresh).await;
    assert_eq!(
        d.storage_status(Method::PUT, "/pub/chat/b", &fresh_session.token)
            .await,
        StatusCode::CREATED
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_parent_revoked_by_id_before_first_use_cannot_sign_in_apps() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let root = d
        .signer
        .signin(ClientId::new("root.test").unwrap())
        .await
        .unwrap();

    GrantManager::new(&root)
        .revoke(&d.parent.jti)
        .await
        .unwrap();

    let app = d.app(CHAT, "/priv/chat/:rw");
    assert_eq!(d.exchange_status(&app).await, StatusCode::UNAUTHORIZED);
    assert_eq!(d.reconnect_status(CHAT).await, StatusCode::UNAUTHORIZED);
    d.parent_signout().await.unwrap();
}

#[tokio::test]
#[pubky_testnet::test]
async fn app_signout_keeps_the_parent_and_other_apps() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let (chat, shop) = (d.app(CHAT, "/pub/chat/:rw"), d.app(SHOP, "/pub/shop/:rw"));
    let chat_session = d.exchange(&chat).await;
    let shop_session = d.exchange(&shop).await;

    let response = d.delete_session(&d.chain_body(&chat)).await;
    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(
        d.storage_status(Method::PUT, "/pub/chat/a", &chat_session.token)
            .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        d.storage_status(Method::PUT, "/pub/shop/a", &shop_session.token)
            .await,
        StatusCode::CREATED
    );
    // Signing out creates no block, so a new child can sign in without a reconnect.
    d.exchange(&d.app(CHAT, "/pub/chat/:rw")).await;
}

#[tokio::test]
#[pubky_testnet::test]
async fn parent_signout_ends_every_child_and_future_exchanges() {
    let testnet = build_full_testnet().await;
    let d = ParentGrant::new(&testnet).await;
    let chat = d.app(CHAT, "/pub/chat/:rw");
    let session = d.exchange(&chat).await;
    let unexchanged = d.app(SHOP, "/pub/shop/:rw");

    d.parent_signout().await.unwrap();

    assert_eq!(
        d.storage_status(Method::PUT, "/pub/chat/a", &session.token)
            .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(d.exchange_status(&chat).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        d.exchange_status(&unexchanged).await,
        StatusCode::UNAUTHORIZED
    );
}
