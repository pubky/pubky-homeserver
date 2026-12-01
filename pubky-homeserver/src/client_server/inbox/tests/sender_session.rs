//! `/inbox/v1/session`: sender sign-in, session checks, and logout.

use axum::http::{Method, StatusCode};
use pubky_common::{
    auth::{
        jws::{sign_jws, PopNonce, POP_JWS_TYP},
        pop::PopProofClaims,
    },
    crypto::Keypair,
};
use serde_json::json;

use super::support::{now_unix, session_data, TestApp, TestSender};

const SESSION_PATH: &str = "/inbox/v1/session";

async fn assert_invalid_authentication(app: &TestApp, body: &serde_json::Value) {
    let response = app
        .request(Method::POST, SESSION_PATH, None, Some(body))
        .await;
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        response.body
    );
    assert_eq!(response.error_code(), "invalid_authentication");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_valid_proof_creates_a_session_for_a_sender_without_an_account() {
    let app = TestApp::new().await;
    let sender = TestSender::new();

    let response = app.sign_in_sender_from(&sender, "203.0.113.7").await;

    assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
    assert!(response.body["access_token"].is_string());
    assert!(response.body["expires_at"].is_string());
    assert_eq!(app.count_rows("inbox_sender_sessions").await, 1);
    assert_eq!(app.count_rows("users").await, 0, "no account is created");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_proof_for_another_homeserver_or_purpose_is_rejected() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let other_homeserver = Keypair::random().public_key();

    for data in [
        session_data(&other_homeserver),
        json!({ "type": "pubky-inbox-session-v1", "audience": format!("pubky{}", app.homeserver().z32()) }),
        json!({ "type": "something-else", "audience": app.homeserver().z32() }),
        json!({ "type": "pubky-inbox-session-v1", "audience": app.homeserver().z32(), "x": 1 }),
    ] {
        let body = sender.session_request_with(&data, now_unix());
        assert_invalid_authentication(&app, &body).await;
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn forged_or_expired_credentials_are_rejected() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let data = session_data(&app.homeserver());

    // Signed by a key the grant doesn't bind.
    let forged_proof = sender.sign_proof(&Keypair::random(), &data, now_unix());
    assert_invalid_authentication(&app, &json!({ "grant": sender.jws, "pop": forged_proof })).await;

    // An expired grant.
    let now = now_unix();
    let expired = TestSender::valid_between(now - 7200, now - 3600);
    assert_invalid_authentication(&app, &expired.session_request(&app.homeserver())).await;

    // A homeserver PoP token isn't a custom proof.
    let homeserver_pop = sign_jws(
        &sender.client,
        POP_JWS_TYP,
        &PopProofClaims {
            aud: app.homeserver(),
            gid: sender.id.clone(),
            nonce: PopNonce::generate(),
            iat: now,
        },
    );
    assert_invalid_authentication(&app, &json!({ "grant": sender.jws, "pop": homeserver_pop }))
        .await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_proof_at_the_maximum_age_is_rejected_and_one_just_under_it_accepted() {
    let app = TestApp::new().await;
    // Issued before the proofs, which must fall within the grant's validity.
    let now = now_unix();
    let sender = TestSender::valid_between(now - 600, now + 3600);
    let data = session_data(&app.homeserver());

    assert_invalid_authentication(&app, &sender.session_request_with(&data, now_unix() - 120))
        .await;

    let fresh = sender.session_request_with(&data, now_unix() - 110);
    let response = app
        .request(Method::POST, SESSION_PATH, None, Some(&fresh))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.body);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_replayed_proof_is_rejected() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let body = sender.session_request(&app.homeserver());

    let first = app
        .request(Method::POST, SESSION_PATH, None, Some(&body))
        .await;
    assert_eq!(first.status, StatusCode::CREATED);

    assert_invalid_authentication(&app, &body).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn concurrent_exchanges_of_one_proof_create_one_session() {
    let app = std::sync::Arc::new(TestApp::new().await);
    let body = TestSender::new().session_request(&app.homeserver());

    let exchanges: Vec<_> = (0..10)
        .map(|_| {
            let app = std::sync::Arc::clone(&app);
            let body = body.clone();
            tokio::spawn(async move {
                app.request(Method::POST, SESSION_PATH, None, Some(&body))
                    .await
                    .status
            })
        })
        .collect();
    let mut created = 0;
    for exchange in exchanges {
        if exchange.await.unwrap() == StatusCode::CREATED {
            created += 1;
        }
    }

    assert_eq!(created, 1);
    assert_eq!(app.count_rows("inbox_sender_sessions").await, 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn oversized_credentials_and_malformed_bodies_are_rejected() {
    let app = TestApp::new().await;
    let sender = TestSender::new();

    let oversized = json!({ "grant": "a".repeat(64 * 1024 + 1), "pop": "b" });
    let response = app
        .request(Method::POST, SESSION_PATH, None, Some(&oversized))
        .await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.error_code(), "credential_too_large");

    let unknown_field = json!({ "grant": sender.jws, "pop": "x", "extra": 1 });
    let response = app
        .request(Method::POST, SESSION_PATH, None, Some(&unknown_field))
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), "invalid_request");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn sign_ins_beyond_the_limit_per_ip_are_rate_limited_failed_ones_included() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.sign_ins_per_ip_per_day = 2;
        inbox.sign_in_burst_per_ip = 2;
    })
    .await;
    let failing = json!({ "grant": "not-a-grant", "pop": "x" });

    let failed = app
        .request_from(
            "198.51.100.1",
            Method::POST,
            SESSION_PATH,
            None,
            Some(&failing),
        )
        .await;
    assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    app.sender_token_from(&TestSender::new(), "198.51.100.1")
        .await;
    let limited = app
        .sign_in_sender_from(&TestSender::new(), "198.51.100.1")
        .await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
    assert!(limited.retry_after() > 0);
    // Another network has its own limit.
    app.sender_token_from(&TestSender::new(), "198.51.100.2")
        .await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_session_reports_its_identity_and_ends_on_logout() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let token = app.sender_token(&sender).await;
    let other_token = app.sender_token(&sender).await;

    let status = app
        .request(Method::GET, SESSION_PATH, Some(&token), None)
        .await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.body["identity"], sender.identity());

    let logout = app
        .request(Method::DELETE, SESSION_PATH, Some(&token), None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let after = app
        .request(Method::GET, SESSION_PATH, Some(&token), None)
        .await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
    assert_eq!(after.error_code(), "unauthenticated");
    let other = app
        .request(Method::GET, SESSION_PATH, Some(&other_token), None)
        .await;
    assert_eq!(
        other.status,
        StatusCode::OK,
        "only the presented session ends"
    );
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_expired_session_is_reported_as_expired() {
    let app = TestApp::new().await;
    let token = app.sender_token(&TestSender::new()).await;
    sqlx::query("UPDATE inbox_sender_sessions SET expires_at = now() - interval '1 second'")
        .execute(app.context.sql_db.pool())
        .await
        .unwrap();

    let response = app
        .request(Method::GET, SESSION_PATH, Some(&token), None)
        .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.error_code(), "session_expired");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_grant_session_bearer_is_not_a_sender_session() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;

    let response = app
        .request(
            Method::GET,
            SESSION_PATH,
            Some(&recipient.grant_token),
            None,
        )
        .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.error_code(), "unauthenticated");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_new_session_beyond_the_limit_evicts_the_oldest() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let oldest = app.sender_token(&sender).await;
    for _ in 0..10 {
        app.sender_token(&sender).await;
    }

    let response = app
        .request(Method::GET, SESSION_PATH, Some(&oldest), None)
        .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(app.count_rows("inbox_sender_sessions").await, 10);
}
