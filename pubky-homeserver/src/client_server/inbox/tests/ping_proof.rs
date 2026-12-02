//! `POST /inbox/pings`: the proof that authenticates a send.

use axum::http::StatusCode;
use pubky_common::{
    auth::{
        jws::{sign_jws, PopNonce, POP_JWS_TYP},
        pop::PopProofClaims,
    },
    crypto::Keypair,
};
use serde_json::{json, Value};

use super::support::{now_unix, ping, ping_proof_data, TestApp, TestSender};

async fn assert_invalid_authentication(app: &TestApp, request: &Value) {
    let response = app.post_send_request(request).await;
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
async fn a_sender_without_an_account_here_sends_with_a_signed_ping() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let sender = TestSender::new();

    let response = app
        .send_ping(&sender, &ping(&recipient, "s1", "hello"))
        .await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(
        app.pending(&recipient).await[0]["sender"],
        sender.identity()
    );
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_proof_for_another_homeserver_or_purpose_is_rejected() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let sender = TestSender::new();
    let ping = ping(&recipient, "s1", "x");
    let homeserver = app.homeserver().z32();
    let other_homeserver = Keypair::random().public_key();

    for data in [
        ping_proof_data(&other_homeserver, &ping),
        json!({ "type": "pubky-inbox-ping-v1", "audience": format!("pubky{homeserver}"), "ping": ping }),
        json!({ "type": "something-else", "audience": homeserver, "ping": ping }),
        json!({ "type": "pubky-inbox-ping-v1", "audience": homeserver, "ping": ping, "x": 1 }),
        json!({ "type": "pubky-inbox-ping-v1", "audience": homeserver }),
        json!(["pubky-inbox-ping-v1", homeserver, ping]),
    ] {
        let request = sender.send_request_with(&data, now_unix());
        assert_invalid_authentication(&app, &request).await;
    }
    assert!(app.pending(&recipient).await.is_empty());
}

#[tokio::test]
#[pubky_test_utils::test]
async fn forged_or_expired_credentials_are_rejected() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let sender = TestSender::new();
    let ping = ping(&recipient, "s1", "x");
    let data = ping_proof_data(&app.homeserver(), &ping);
    let now = now_unix();

    // Signed by a key the grant doesn't bind.
    let forged_proof = sender.sign_proof(&Keypair::random(), &data, now);
    assert_invalid_authentication(&app, &json!({ "grant": sender.jws, "pop": forged_proof })).await;

    // An expired grant.
    let expired = TestSender::valid_between(now - 7200, now - 3600);
    assert_invalid_authentication(&app, &expired.send_request(&app.homeserver(), &ping)).await;

    // A homeserver PoP token isn't a ping proof.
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
    assert!(app.pending(&recipient).await.is_empty());
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_proof_is_accepted_only_while_it_is_fresh() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    // Issued before the proofs, which must fall within the grant's validity.
    let now = now_unix();
    let sender = TestSender::valid_between(now - 600, now + 3600);
    let data = ping_proof_data(&app.homeserver(), &ping(&recipient, "s1", "x"));

    // At the maximum age of 120 seconds, and further ahead than the 30
    // seconds of clock skew a proof may have.
    assert_invalid_authentication(&app, &sender.send_request_with(&data, now - 120)).await;
    assert_invalid_authentication(&app, &sender.send_request_with(&data, now + 60)).await;

    let fresh = sender.send_request_with(&data, now_unix() - 110);
    let response = app.post_send_request(&fresh).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_request_sent_twice_replaces_the_ping_with_an_equal_one() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let request = TestSender::new().send_request(&app.homeserver(), &ping(&recipient, "s1", "x"));

    // Proofs aren't recorded, so a fresh one is accepted again.
    for _ in 0..2 {
        let response = app.post_send_request(&request).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    }

    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["payload"], "x");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn oversized_credentials_and_malformed_bodies_are_rejected() {
    let app = TestApp::new().await;
    let sender = TestSender::new();

    let oversized_grant = json!({ "grant": "a".repeat(16 * 1024 + 1), "pop": "b" });
    let response = app.post_send_request(&oversized_grant).await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.error_code(), "credential_too_large");

    let oversized_body = json!({ "grant": "a".repeat(32 * 1024), "pop": "b" });
    let response = app.post_send_request(&oversized_body).await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.error_code(), "request_too_large");

    let unknown_field = json!({ "grant": sender.jws, "pop": "x", "extra": 1 });
    let response = app.post_send_request(&unknown_field).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), "invalid_request");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn rejected_requests_count_against_their_origins_send_rate() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.sends_per_origin_ip_per_minute = 30;
        inbox.send_burst_per_origin_ip = 10;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let ping = ping(&recipient, "s1", "x");
    let origin = "198.51.100.1";
    let invalid_proof = json!({ "grant": "not-a-grant", "pop": "x" });
    let invalid_ping = TestSender::new().send_request(&app.homeserver(), &json!({ "path": "x" }));

    // Each rejected request takes one of the origin's 10 sends.
    for request in [&invalid_proof, &invalid_ping].repeat(5) {
        let rejected = app.post_send_request_from(origin, request).await;
        assert!(
            rejected.status == StatusCode::UNAUTHORIZED
                || rejected.status == StatusCode::BAD_REQUEST,
            "{}",
            rejected.body
        );
    }
    let limited = app.send_ping_from(origin, &TestSender::new(), &ping).await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "ip_rate_limited");
    assert!(limited.retry_after() > 0);
    // Another network has its own rate.
    let other_origin = app
        .send_ping_from("198.51.100.2", &TestSender::new(), &ping)
        .await;
    assert_eq!(other_origin.status, StatusCode::OK, "{}", other_origin.body);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sender_over_its_own_rate_leaves_its_origins_rate_to_others() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.sends_per_origin_ip_per_minute = 30;
        inbox.send_burst_per_origin_ip = 12;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let ping = ping(&recipient, "s1", "x");
    let busy_sender = TestSender::new();

    // The sender uses its own 10 sends, then is rejected 5 times.
    for _ in 0..10 {
        let sent = app.send_ping(&busy_sender, &ping).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    }
    for _ in 0..5 {
        let limited = app.send_ping(&busy_sender, &ping).await;
        assert_eq!(limited.error_code(), "rate_limited");
    }

    // The rejections took nothing from the origin: 2 of its 12 sends are left.
    for _ in 0..2 {
        let sent = app.send_ping(&TestSender::new(), &ping).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    }
}
