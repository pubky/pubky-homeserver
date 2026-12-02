//! `/inbox/pings`: sending, receiving, and acknowledging.

use std::{sync::Arc, time::Duration};

use axum::http::{Method, StatusCode};
use pubky_common::{capabilities::Capability, crypto::Keypair};
use serde_json::{json, Value};

use super::support::{inbox_path, ping, TestApp, TestRecipient, TestSender};
use crate::client_server::inbox::pings::limits::MAX_LONG_POLLS_PER_GRANT;

/// Signs in a new sender and a new recipient.
async fn sender_and_recipient(app: &TestApp) -> (String, TestRecipient) {
    let sender_token = app.sender_token(&TestSender::new()).await;
    let recipient = app.sign_up_recipient().await;
    (sender_token, recipient)
}

async fn send_ok(app: &TestApp, token: &str, ping: &Value) -> Value {
    let response = app.send_ping(token, ping).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    response.body
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sent_ping_is_fetched_by_its_recipient_and_acknowledged() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let sender_token = app.sender_token(&sender).await;
    let recipient = app.sign_up_recipient().await;

    let accepted = send_ok(&app, &sender_token, &ping(&recipient, "s1", "hello")).await;
    assert!(accepted["accepted_at"].is_string());
    assert!(accepted["expires_at"].is_string());

    let fetch = app.fetch(&recipient.grant_token, "").await;
    assert_eq!(fetch.headers[axum::http::header::CACHE_CONTROL], "no-store");
    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["sender"], sender.identity());
    assert_eq!(pending[0]["path"], "/pub/test.app/s1/.inbox");
    assert_eq!(pending[0]["payload"], "hello");
    assert_eq!(app.pending(&recipient).await.len(), 1, "reads don't remove");

    let ack = app.acknowledge(&recipient.grant_token, &pending).await;
    assert_eq!(ack.status, StatusCode::NO_CONTENT);
    assert!(app.pending(&recipient).await.is_empty());
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_recipient_without_an_account_here_has_no_inbox() {
    let app = TestApp::new().await;
    let sender_token = app.sender_token(&TestSender::new()).await;
    let stranger = Keypair::random().public_key().z32();

    let response = app
        .send_ping(
            &sender_token,
            &json!({ "path": inbox_path("s1"), "recipient": stranger, "payload": "x" }),
        )
        .await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), "inbox_not_found");
    assert_eq!(app.count_rows("inbox_pings").await, 0);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_disabled_recipient_gets_no_new_pings_but_can_fetch_and_acknowledge() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "before")).await;
    app.context
        .user_service
        .admin_disable(&recipient.root.public_key())
        .await
        .unwrap();

    let other_sender = app.sender_token(&TestSender::new()).await;
    let rejected = app
        .send_ping(&other_sender, &ping(&recipient, "s1", "after"))
        .await;
    assert_eq!(rejected.status, StatusCode::NOT_FOUND);
    assert_eq!(rejected.error_code(), "inbox_not_found");

    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    let ack = app.acknowledge(&recipient.grant_token, &pending).await;
    assert_eq!(ack.status, StatusCode::NO_CONTENT);
    assert!(app.pending(&recipient).await.is_empty());
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_disabled_sender_can_still_send() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    app.context
        .user_service
        .create(&sender.root.public_key())
        .await
        .unwrap();
    app.context
        .user_service
        .admin_disable(&sender.root.public_key())
        .await
        .unwrap();
    let sender_token = app.sender_token(&sender).await;
    let recipient = app.sign_up_recipient().await;

    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn each_route_requires_its_own_kind_of_session() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;

    // A grant session can't send, and a sender session can't receive.
    let send = app
        .send_ping(&recipient.grant_token, &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(send.status, StatusCode::UNAUTHORIZED);
    assert_eq!(send.error_code(), "unauthenticated");
    let fetch = app.fetch(&sender_token, "").await;
    assert_eq!(fetch.status, StatusCode::UNAUTHORIZED);
    assert_eq!(fetch.error_code(), "unauthenticated");
    let ack = app
        .request(
            Method::POST,
            "/inbox/pings/ack",
            Some(&sender_token),
            Some(&json!({ "pings": [] })),
        )
        .await;
    assert_eq!(ack.status, StatusCode::UNAUTHORIZED);

    // No credentials at all.
    let anonymous = app.request(Method::GET, "/inbox/pings", None, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_revoked_grant_can_no_longer_fetch() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;

    let signout = app
        .request(
            Method::DELETE,
            "/auth/grant/session",
            Some(&recipient.grant_token),
            None,
        )
        .await;
    assert!(signout.status.is_success(), "{}", signout.body);

    let fetch = app.fetch(&recipient.grant_token, "").await;
    assert_eq!(fetch.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_sender_comes_only_from_the_session() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    let mut forged = ping(&recipient, "s1", "x");
    forged["sender"] = json!(Keypair::random().public_key().z32());

    let response = app.send_ping(&sender_token, &forged).await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), "invalid_request");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn users_cannot_fetch_or_acknowledge_other_users_pings() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    let other = app.sign_up_recipient().await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    let pending = app.pending(&recipient).await;

    assert!(app.pending(&other).await.is_empty());
    let ack = app.acknowledge(&other.grant_token, &pending).await;
    assert_eq!(ack.status, StatusCode::NO_CONTENT);
    assert_eq!(app.pending(&recipient).await.len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_ping_at_a_pending_path_replaces_it_and_an_outdated_acknowledgment_keeps_it() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "first")).await;
    let first = app.pending(&recipient).await;

    send_ok(&app, &sender_token, &ping(&recipient, "s1", "second")).await;
    app.acknowledge(&recipient.grant_token, &first).await;

    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["payload"], "second");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn pings_are_returned_oldest_first_up_to_the_limit() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    for name in ["a", "b", "c"] {
        app.open_inbox(&recipient, &inbox_path(name)).await;
        send_ok(&app, &sender_token, &ping(&recipient, name, name)).await;
    }

    let response = app.fetch(&recipient.grant_token, "?limit=2").await;

    let paths: Vec<&str> = response.body["pings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ping| ping["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, [inbox_path("a"), inbox_path("b")]);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn invalid_sends_and_fetches_are_rejected() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    let cases = [
        (
            json!({ "path": "/pub/test.app/s1/x", "recipient": recipient.identity() }),
            StatusCode::BAD_REQUEST,
            "invalid_path",
        ),
        (
            ping(&recipient, "s1", ""),
            StatusCode::BAD_REQUEST,
            "invalid_payload",
        ),
        (
            ping(&recipient, "s1", &"a".repeat(513)),
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ),
        (
            json!({ "path": inbox_path("s1"), "recipient": "alice", "payload": "x" }),
            StatusCode::BAD_REQUEST,
            "invalid_recipient",
        ),
        (
            json!({ "path": inbox_path("s1"), "recipient": recipient.identity(), "payload": "x", "ttl_seconds": 0 }),
            StatusCode::BAD_REQUEST,
            "invalid_ttl",
        ),
    ];
    for (body, status, code) in cases {
        let response = app.send_ping(&sender_token, &body).await;
        assert_eq!(response.status, status, "{body}");
        assert_eq!(response.error_code(), code, "{body}");
    }

    for query in [
        "?limit=0",
        "?limit=101",
        "?wait=26",
        "?other=1",
        "?after=abc",
    ] {
        let response = app.fetch(&recipient.grant_token, query).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(response.error_code(), "invalid_request", "{query}");
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_requested_ttl_is_capped_at_the_maximum() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;

    let accepted = send_ok(
        &app,
        &sender_token,
        &json!({ "path": inbox_path("s1"), "recipient": recipient.identity(), "payload": "x", "ttl_seconds": i64::MAX }),
    )
    .await;

    let accepted_at = time::OffsetDateTime::parse(
        accepted["accepted_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let expires_at = time::OffsetDateTime::parse(
        accepted["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let ttl = (expires_at - accepted_at).whole_seconds();
    assert!(
        (365 * 24 * 3600 - 1..=365 * 24 * 3600).contains(&ttl),
        "{ttl}"
    );
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_full_inbox_rejects_new_pings_but_accepts_replacements_and_other_inboxes() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_inbox = 2;
        inbox.max_pending_per_origin_ip_per_inbox = 2;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    app.open_inbox(&recipient, &inbox_path("s2")).await;
    let first = app.sender_token(&TestSender::new()).await;
    let second = app.sender_token(&TestSender::new()).await;
    let third = app.sender_token(&TestSender::new()).await;
    send_ok(&app, &first, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &second, &ping(&recipient, "s1", "x")).await;

    let full = app.send_ping(&third, &ping(&recipient, "s1", "x")).await;
    assert_eq!(full.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(full.error_code(), "inbox_full");
    assert_eq!(full.retry_after(), 60);

    send_ok(&app, &first, &ping(&recipient, "s1", "replacement")).await;
    send_ok(&app, &third, &ping(&recipient, "s2", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_recipients_inboxes_together_hold_at_most_the_recipient_limit() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_recipient = 2;
        inbox.max_pending_per_inbox = 2;
        inbox.max_pending_per_origin_ip_per_inbox = 2;
    })
    .await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    for name in ["s2", "s3"] {
        app.open_inbox(&recipient, &inbox_path(name)).await;
    }
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s2", "x")).await;

    let full = app
        .send_ping(&sender_token, &ping(&recipient, "s3", "x"))
        .await;

    assert_eq!(full.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(full.error_code(), "inbox_full");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn pings_count_against_the_network_they_are_sent_from() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_sender = 5;
        inbox.max_pending_per_origin_ip = 5;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let sender = app.sender_token(&TestSender::new()).await;
    let other_sender = app.sender_token(&TestSender::new()).await;
    for name in ["a", "b", "c", "d", "e"] {
        app.open_inbox(&recipient, &inbox_path(name)).await;
        let response = app
            .send_ping_from("198.51.100.7", &sender, &ping(&recipient, name, "x"))
            .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    }

    let same_network = app
        .send_ping_from("198.51.100.7", &other_sender, &ping(&recipient, "a", "x"))
        .await;
    assert_eq!(same_network.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(same_network.error_code(), "ip_limit");

    let other_network = app
        .send_ping_from("198.51.100.8", &other_sender, &ping(&recipient, "a", "x"))
        .await;
    assert_eq!(
        other_network.status,
        StatusCode::OK,
        "{}",
        other_network.body
    );
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_identity_can_send_only_so_fast_replacements_included() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    for _ in 0..10 {
        send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    }

    let limited = app
        .send_ping(&sender_token, &ping(&recipient, "s1", "x"))
        .await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn expired_pings_are_hidden_and_free_their_place() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_inbox = 1;
        inbox.max_pending_per_origin_ip_per_inbox = 1;
    })
    .await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    sqlx::query("UPDATE inbox_pings SET expires_at = now() - interval '1 second'")
        .execute(app.context.sql_db.pool())
        .await
        .unwrap();

    assert!(app.pending(&recipient).await.is_empty());
    let other_sender = app.sender_token(&TestSender::new()).await;
    send_ok(&app, &other_sender, &ping(&recipient, "s1", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_wakes_when_a_ping_arrives() {
    let app = Arc::new(TestApp::new().await);
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);

    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "?wait=20").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "the fetch waits for a ping");
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;

    let response = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the notification wakes the fetch")
        .unwrap();
    assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_times_out_with_an_empty_list() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;

    let response = app.fetch(&recipient.grant_token, "?wait=1").await;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["pings"], json!([]));
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_of_a_revoked_grant_gets_no_pings() {
    let app = Arc::new(TestApp::new().await);
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "?wait=20").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    app.request(
        Method::DELETE,
        "/auth/grant/session",
        Some(&recipient.grant_token),
        None,
    )
    .await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;

    let response = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn shutdown_ends_waiting_fetches() {
    let app = Arc::new(TestApp::new().await);
    let recipient = Arc::new(app.sign_up_recipient().await);
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "?wait=25").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    app.shutdown.cancel();

    let response = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("shutdown ends the wait")
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["pings"], json!([]));
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_long_poll_beyond_the_limit_is_rejected_while_the_oldest_is_young() {
    let app = Arc::new(TestApp::new().await);
    let recipient = Arc::new(app.sign_up_recipient().await);
    let polls: Vec<_> = (0..MAX_LONG_POLLS_PER_GRANT)
        .map(|_| {
            let app = Arc::clone(&app);
            let recipient = Arc::clone(&recipient);
            tokio::spawn(async move { app.fetch(&recipient.grant_token, "?wait=20").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let rejected = app.fetch(&recipient.grant_token, "?wait=20").await;

    assert_eq!(rejected.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rejected.error_code(), "rate_limited");
    app.shutdown.cancel();
    for poll in polls {
        poll.await.unwrap();
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_inbox_is_advertised_and_can_be_disabled() {
    let enabled = TestApp::new().await;
    let info = enabled.request(Method::GET, "/info", None, None).await;
    assert!(info.body["features"]
        .as_array()
        .unwrap()
        .contains(&json!("inbox")));

    let disabled = TestApp::with_inbox_config(|inbox| inbox.enabled = false).await;
    let info = disabled.request(Method::GET, "/info", None, None).await;
    assert!(!info.body["features"]
        .as_array()
        .unwrap()
        .contains(&json!("inbox")));
    let session = disabled
        .sign_in_sender_from(&TestSender::new(), "203.0.113.1")
        .await;
    assert!(session.status.is_client_error(), "{}", session.status);
    assert_eq!(disabled.count_rows("inbox_sender_sessions").await, 0);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_metrics_report_pending_pings_and_their_limit() {
    let app = TestApp::with_inbox_config(|inbox| inbox.max_pending_total = 1234).await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;

    let text = app.context.metrics.render().unwrap();

    let sample = |name: &str| {
        text.lines()
            .find(|line| line.starts_with(&format!("{name}{{")))
            .and_then(|line| line.rsplit(' ').next())
            .unwrap_or_else(|| panic!("no {name} in:\n{text}"))
            .to_owned()
    };
    assert_eq!(sample("inbox_pending_pings"), "1");
    assert_eq!(sample("inbox_pending_pings_limit"), "1234");
    assert_eq!(sample("inbox_pings_sent_total"), "1");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_ping_can_have_no_payload() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;

    send_ok(
        &app,
        &sender_token,
        &json!({ "path": inbox_path("s1"), "recipient": recipient.identity() }),
    )
    .await;

    let pending = app.pending(&recipient).await;
    assert_eq!(pending[0]["payload"], Value::Null);
    let empty = app
        .send_ping(
            &sender_token,
            &json!({ "path": inbox_path("s1"), "recipient": recipient.identity(), "payload": "" }),
        )
        .await;
    assert_eq!(empty.error_code(), "invalid_payload", "empty is not absent");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sender_can_only_send_to_paths_its_grant_may_write() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let sender = TestSender::with_capabilities(vec![
        Capability::read_write("/pub/test.app/").unwrap(),
        Capability::read("/pub/other.app/").unwrap(),
    ]);
    let token = app.sender_token(&sender).await;

    send_ok(&app, &token, &ping(&recipient, "s1", "x")).await;
    for path in ["/pub/other.app/.inbox", "/priv/test.app/.inbox"] {
        app.open_inbox(&recipient, path).await;
        let rejected = app
            .send_ping(
                &token,
                &json!({ "path": path, "recipient": recipient.identity(), "payload": "x" }),
            )
            .await;
        assert_eq!(rejected.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(rejected.error_code(), "path_not_permitted", "{path}");
    }
    assert_eq!(app.count_rows("inbox_pings").await, 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_app_fetches_only_the_pings_its_grant_may_read() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    for path in [
        "/pub/test.app/a/.inbox",
        "/pub/other.app/b/.inbox",
        "/priv/test.app/c/.inbox",
        "/pub/test.app_evil/d/.inbox",
    ] {
        app.open_inbox(&recipient, path).await;
        send_ok(
            &app,
            &sender_token,
            &json!({ "path": path, "recipient": recipient.identity() }),
        )
        .await;
    }
    let scoped = app
        .grant_session_with(
            &recipient.root,
            vec![
                Capability::read("/pub/test.app/").unwrap(),
                Capability::read("/priv/test.app/c/.inbox").unwrap(),
                Capability::write("/pub/other.app/").unwrap(),
            ],
        )
        .await;

    let fetched = app.fetch(&scoped, "").await;

    let paths: Vec<&str> = fetched.body["pings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ping| ping["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["/pub/test.app/a/.inbox", "/priv/test.app/c/.inbox"]);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_app_can_only_acknowledge_pings_its_grant_may_write() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    let pending = app.pending(&recipient).await;
    let read_only = app
        .grant_session_with(
            &recipient.root,
            vec![Capability::read("/pub/test.app/").unwrap()],
        )
        .await;
    let read_write = app
        .grant_session_with(
            &recipient.root,
            vec![Capability::read_write("/pub/test.app/").unwrap()],
        )
        .await;

    let ignored = app.acknowledge(&read_only, &pending).await;
    assert_eq!(ignored.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.pending(&recipient).await.len(),
        1,
        "read-only can't drop it"
    );

    app.acknowledge(&read_write, &pending).await;
    assert!(app.pending(&recipient).await.is_empty());
}

#[tokio::test]
#[pubky_test_utils::test]
async fn long_polls_are_limited_per_app() {
    let app = Arc::new(TestApp::new().await);
    let recipient = Arc::new(app.sign_up_recipient().await);
    let other_app = app.grant_session(&recipient.root).await;
    let polls: Vec<_> = (0..MAX_LONG_POLLS_PER_GRANT)
        .map(|_| {
            let app = Arc::clone(&app);
            let recipient = Arc::clone(&recipient);
            tokio::spawn(async move { app.fetch(&recipient.grant_token, "?wait=20").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let other = tokio::spawn({
        let app = Arc::clone(&app);
        async move { app.fetch(&other_app, "?wait=1").await }
    });

    let other = other.await.unwrap();
    assert_eq!(
        other.status,
        StatusCode::OK,
        "another app has its own limit"
    );
    app.shutdown.cancel();
    for poll in polls {
        poll.await.unwrap();
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_ping_needs_an_open_inbox_and_closing_it_deletes_its_pings() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;

    let unopened = app
        .send_ping(&sender_token, &ping(&recipient, "s2", "x"))
        .await;
    assert_eq!(unopened.status, StatusCode::NOT_FOUND);
    assert_eq!(unopened.error_code(), "inbox_not_found");

    app.open_inbox(&recipient, &inbox_path("s2")).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s2", "x")).await;
    // Rewriting a marker keeps the inbox's pings.
    app.open_inbox(&recipient, &inbox_path("s2")).await;
    assert_eq!(app.count_rows("inbox_pings").await, 2);

    app.close_inbox(&recipient, &inbox_path("s2")).await;

    let paths: Vec<Value> = app
        .pending(&recipient)
        .await
        .iter()
        .map(|ping| ping["path"].clone())
        .collect();
    assert_eq!(paths, [json!(inbox_path("s1"))]);
    assert_eq!(app.count_rows("inbox_pings").await, 1);
    let closed = app
        .send_ping(&sender_token, &ping(&recipient, "s2", "x"))
        .await;
    assert_eq!(closed.error_code(), "inbox_not_found");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn each_sender_holds_one_pending_ping_per_inbox() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;

    send_ok(&app, &sender_token, &ping(&recipient, "s1", "first")).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "second")).await;

    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["payload"], "second");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn deleting_a_user_deletes_the_pings_to_them() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;

    sqlx::query("DELETE FROM users WHERE public_key = $1")
        .bind(recipient.identity())
        .execute(app.context.sql_db.pool())
        .await
        .unwrap();

    assert_eq!(app.count_rows("inbox_pings").await, 0);
}

/// The paths of the pings in a fetch response, in order.
fn paths_of(response_body: &Value) -> Vec<String> {
    response_body["pings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ping| ping["path"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_after_a_cursor_returns_only_newer_pings() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    for name in ["a", "b", "c"] {
        app.open_inbox(&recipient, &inbox_path(name)).await;
        send_ok(&app, &sender_token, &ping(&recipient, name, "x")).await;
    }
    let first_page = app.fetch(&recipient.grant_token, "?limit=2").await;
    assert_eq!(
        paths_of(&first_page.body),
        [inbox_path("a"), inbox_path("b")]
    );
    let cursor = first_page.body["pings"][1]["cursor"].as_str().unwrap();

    // Nothing was acknowledged, and the fetch still moves on.
    let second_page = app
        .fetch(&recipient.grant_token, &format!("?after={cursor}"))
        .await;
    assert_eq!(paths_of(&second_page.body), [inbox_path("c")]);

    // A replaced ping moves behind the cursor, so the client sees the new
    // version.
    send_ok(&app, &sender_token, &ping(&recipient, "a", "newer")).await;
    let cursor = second_page.body["pings"][0]["cursor"].as_str().unwrap();
    let third_page = app
        .fetch(&recipient.grant_token, &format!("?after={cursor}"))
        .await;
    assert_eq!(paths_of(&third_page.body), [inbox_path("a")]);
    assert_eq!(third_page.body["pings"][0]["payload"], "newer");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_after_a_cursor_wakes_only_for_newer_pings() {
    let app = Arc::new(TestApp::new().await);
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "seen")).await;
    let cursor = app.pending(&recipient).await[0]["cursor"]
        .as_str()
        .unwrap()
        .to_owned();

    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move {
            app.fetch(&recipient.grant_token, &format!("?wait=20&after={cursor}"))
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !waiting.is_finished(),
        "the pending ping is behind the cursor"
    );
    let other_sender = app.sender_token(&TestSender::new()).await;
    send_ok(&app, &other_sender, &ping(&recipient, "s1", "new")).await;

    let response = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the newer ping wakes the fetch")
        .unwrap();
    assert_eq!(response.body["pings"][0]["payload"], "new");
    assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_can_be_limited_to_one_inbox_the_session_may_read() {
    let app = TestApp::new().await;
    let (sender_token, recipient) = sender_and_recipient(&app).await;
    app.open_inbox(&recipient, &inbox_path("s2")).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender_token, &ping(&recipient, "s2", "x")).await;

    let one_inbox = app
        .fetch(
            &recipient.grant_token,
            &format!("?path={}", inbox_path("s2")),
        )
        .await;
    assert_eq!(paths_of(&one_inbox.body), [inbox_path("s2")]);

    let not_an_inbox = app
        .fetch(&recipient.grant_token, "?path=/pub/test.app/s2/")
        .await;
    assert_eq!(not_an_inbox.error_code(), "invalid_path");

    let other_app = app
        .grant_session_with(
            &recipient.root,
            vec![Capability::read("/pub/other.app/").unwrap()],
        )
        .await;
    let outside_the_grant = app
        .fetch(&other_app, &format!("?path={}", inbox_path("s2")))
        .await;
    assert_eq!(outside_the_grant.status, StatusCode::FORBIDDEN);
    assert_eq!(outside_the_grant.error_code(), "path_not_permitted");
}
