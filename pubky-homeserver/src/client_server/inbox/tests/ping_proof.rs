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
    let malformed_body = json!({ "grant": 1 });
    let invalid_proof = json!({ "grant": "not-a-grant", "pop": "x" });
    let invalid_ping = TestSender::new().send_request(&app.homeserver(), &json!({ "path": "x" }));

    // Each rejected request takes one of the origin's 10 sends, wherever it
    // is rejected: reading the body, verifying the proof, or validating the
    // ping.
    let rejected_requests = [
        (&malformed_body, StatusCode::BAD_REQUEST),
        (&invalid_proof, StatusCode::UNAUTHORIZED),
        (&invalid_ping, StatusCode::BAD_REQUEST),
    ];
    for (request, status) in rejected_requests.iter().cycle().take(10) {
        let rejected = app.post_send_request_from(origin, request).await;
        assert_eq!(rejected.status, *status, "{}", rejected.body);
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
async fn a_sender_over_its_own_rate_still_uses_up_its_origins_send_rate() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.sends_per_origin_ip_per_minute = 30;
        inbox.send_burst_per_origin_ip = 12;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let ping = ping(&recipient, "s1", "x");
    let busy_sender = TestSender::new();
    // The sender uses up its own 10 sends from another network.
    for _ in 0..10 {
        let sent = app
            .send_ping_from("198.51.100.2", &busy_sender, &ping)
            .await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    }

    // Each further send is verified and then rejected for the sender's rate.
    // It takes one of the origin's 12 sends all the same, or one sender could
    // have the homeserver verify signatures without end.
    let origin = "198.51.100.1";
    for _ in 0..12 {
        let rejected = app.send_ping_from(origin, &busy_sender, &ping).await;
        assert_eq!(rejected.error_code(), "rate_limited", "{}", rejected.body);
    }
    let limited = app.send_ping_from(origin, &TestSender::new(), &ping).await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "ip_rate_limited");
}
