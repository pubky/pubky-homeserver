//! `/inbox/pings`: sending, receiving, and acknowledging.

use std::{sync::Arc, time::Duration};

use axum::http::{Method, StatusCode};
use futures_util::future::join_all;
use pubky_common::{capabilities::Capability, crypto::Keypair};
use serde_json::{json, Value};

use super::support::{
    inbox_path, ping, TestApp, TestRecipient, TestResponse, TestSender, DEFAULT_INBOX,
};
use crate::client_server::inbox::{
    cleanup::delete_expired_pings,
    limits::{
        LONG_POLL_RETRY_AFTER, MAX_LONG_POLLS_PER_GRANT, POOL_CONNECTIONS, QUERY_SLOT_TIMEOUT,
        REQUEST_BURST_PER_RECIPIENT, STATEMENT_TIMEOUT, STORAGE_RETRY_AFTER_SECONDS,
    },
    notifier::PING_CHANNEL,
    Inbox,
};
use crate::shared::quota::{GlobPattern, HttpMethod, LimitKeyType, PathLimit};

/// A waiting fetch checks the database again only when its wait ends or
/// something wakes it. One that returns within this time, of a wait of 20
/// seconds, was woken.
const WELL_BEFORE_THE_WAIT_ENDS: Duration = Duration::from_secs(2);

/// A new sender, and a new recipient signed in with a created inbox.
async fn sender_and_recipient(app: &TestApp) -> (TestSender, TestRecipient) {
    let sender = TestSender::new();
    let recipient = app.sign_up_recipient().await;
    (sender, recipient)
}

/// Replaces `inbox_pings` with a view that sleeps before reading the real
/// table, so a fetch's check outlasts its two-second wait. The view's snapshot
/// is taken before the sleep, so a ping committed during it is invisible to
/// that check.
async fn delay_inbox_ping_queries(app: &TestApp) {
    let pool = app.context.sql_db.pool();
    sqlx::query("ALTER TABLE inbox_pings RENAME TO inbox_pings_real")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE VIEW inbox_pings AS
         SELECT p.*
         FROM (
             SELECT 1 AS one
             WHERE (SELECT pg_sleep(2.1)) IS NOT NULL
         ) AS delay
         CROSS JOIN LATERAL (SELECT * FROM inbox_pings_real) AS p",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Waits until a fetch's check is running against the delayed view.
async fn wait_for_fetch_query(app: &TestApp) {
    let pool = app.context.sql_db.pool();
    let running = async {
        loop {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND state = 'active'
                   AND query LIKE 'SELECT row_id, sender_pubky%'",
            )
            .fetch_one(pool)
            .await
            .unwrap();
            if count > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), running)
        .await
        .expect("the fetch's check is running");
}

/// Stores a ping in `recipient`'s [`DEFAULT_INBOX`] without a notification.
async fn store_ping_in_real_table(app: &TestApp, recipient: &TestRecipient) {
    sqlx::query(
        "INSERT INTO inbox_pings_real (sender_pubky, recipient_pubky, path, revision,
                                       received_at, expires_at,
                                       origin_network_hash, origin_site_hash)
         VALUES ($1, $2, $3, gen_random_uuid(), now(), now() + interval '1 hour',
                 decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'))",
    )
    .bind(Keypair::random().public_key().z32())
    .bind(recipient.identity())
    .bind(inbox_path(DEFAULT_INBOX))
    .execute(app.context.sql_db.pool())
    .await
    .unwrap();
}

/// The paths of the pings in a fetch response, in order.
fn paths_of(response_body: &Value) -> Vec<String> {
    strings_of(response_body, "path")
}

/// The payloads of the pings in a fetch response, in order.
fn payloads_of(response_body: &Value) -> Vec<String> {
    strings_of(response_body, "payload")
}

fn strings_of(response_body: &Value, field: &str) -> Vec<String> {
    response_body["pings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ping| ping[field].as_str().unwrap().to_owned())
        .collect()
}

async fn send_ok(app: &TestApp, sender: &TestSender, ping: &Value) -> Value {
    let response = app.send_ping(sender, ping).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    response.body
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sent_ping_is_fetched_by_its_recipient_and_acknowledged() {
    let app = TestApp::new().await;
    let sender = TestSender::new();
    let recipient = app.sign_up_recipient().await;

    let accepted = send_ok(&app, &sender, &ping(&recipient, "s1", "hello")).await;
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
    let sender = TestSender::new();
    let stranger = Keypair::random().public_key().z32();

    let response = app
        .send_ping(
            &sender,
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
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "before")).await;
    app.context
        .user_service
        .admin_disable(&recipient.root.public_key())
        .await
        .unwrap();

    let other_sender = TestSender::new();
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

/// Guards a requirement, not a code path: a send never looks its sender up
/// among this homeserver's users, and must not start to.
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
    let recipient = app.sign_up_recipient().await;

    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn receiving_needs_a_grant_session_and_sending_a_proof() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;

    // A grant session's bearer doesn't send: a send needs a signed ping.
    let send = app
        .request(
            Method::POST,
            "/inbox/pings",
            Some(&recipient.grant_token),
            Some(&ping(&recipient, "s1", "x")),
        )
        .await;
    assert_eq!(send.status, StatusCode::BAD_REQUEST);
    assert_eq!(send.error_code(), "invalid_request");

    // A sender's grant isn't a session here, so it can't receive.
    let fetch = app.fetch(&sender.jws, "").await;
    assert_eq!(fetch.status, StatusCode::UNAUTHORIZED);
    assert_eq!(fetch.error_code(), "unauthenticated");
    let ack = app
        .request(
            Method::POST,
            "/inbox/pings/ack",
            Some(&sender.jws),
            Some(&json!({ "pings": [] })),
        )
        .await;
    assert_eq!(ack.status, StatusCode::UNAUTHORIZED);

    // No credentials at all. The session is checked before the rest of the
    // request, so an invalid query or body doesn't change the answer.
    let anonymous = app.request(Method::GET, "/inbox/pings", None, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let invalid_query = app
        .request(Method::GET, "/inbox/pings?limit=0", None, None)
        .await;
    assert_eq!(invalid_query.status, StatusCode::UNAUTHORIZED);
    let invalid_body = app
        .request(
            Method::POST,
            "/inbox/pings/ack",
            None,
            Some(&json!({ "other": 1 })),
        )
        .await;
    assert_eq!(invalid_body.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_unsupported_method_gets_the_inbox_error_envelope() {
    let app = TestApp::new().await;

    for (method, route) in [
        (Method::PUT, "/inbox/pings"),
        (Method::DELETE, "/inbox/pings"),
        (Method::GET, "/inbox/pings/ack"),
    ] {
        let response = app.request(method.clone(), route, None, None).await;

        assert_eq!(
            response.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {route}"
        );
        assert_eq!(response.error_code(), "method_not_allowed");
        let allowed = response.headers[axum::http::header::ALLOW]
            .to_str()
            .unwrap();
        assert!(allowed.contains("POST"), "{allowed}");
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_operators_rate_limits_cover_fetches_and_acknowledgments_but_not_sends() {
    let once_a_minute = |method: Method, path: &str| PathLimit {
        path: GlobPattern::new(path),
        method: HttpMethod(method),
        quota: "1r/m".parse().unwrap(),
        key: LimitKeyType::Ip,
        burst: None,
        whitelist: Vec::new(),
    };
    let app = TestApp::with_config(|config| {
        config.drive.rate_limits = vec![
            once_a_minute(Method::POST, "/inbox/pings"),
            once_a_minute(Method::GET, "/inbox/pings"),
            once_a_minute(Method::POST, "/inbox/pings/ack"),
        ];
    })
    .await;
    let (sender, recipient) = sender_and_recipient(&app).await;

    // Sends have the inbox's own limits, and no rule applies to them.
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "y")).await;

    let pings = app.pending(&recipient).await;
    let second_fetch = app.fetch(&recipient.grant_token, "").await;
    assert_eq!(second_fetch.status, StatusCode::TOO_MANY_REQUESTS);

    let acknowledgment = app.acknowledge(&recipient.grant_token, &pings).await;
    assert_eq!(acknowledgment.status, StatusCode::NO_CONTENT);
    let second_acknowledgment = app.acknowledge(&recipient.grant_token, &pings).await;
    assert_eq!(second_acknowledgment.status, StatusCode::TOO_MANY_REQUESTS);
}

/// How many of `responses` were rejected with `429 rate_limited` and a
/// `Retry-After` delay.
fn count_rate_limited(responses: &[TestResponse]) -> usize {
    responses
        .iter()
        .filter(|response| {
            response.status == StatusCode::TOO_MANY_REQUESTS
                && response.error_code() == "rate_limited"
                && response.retry_after() >= 1
        })
        .count()
}

/// More requests than one grant may start at once: half its recipient's
/// burst, and 20 more.
const MORE_REQUESTS_THAN_ONE_GRANT_MAY_START: u32 = REQUEST_BURST_PER_RECIPIENT / 2 + 20;

#[tokio::test]
#[pubky_test_utils::test]
async fn an_app_that_fetches_too_often_is_limited_and_the_users_other_apps_are_not() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let other_app = app.grant_session(&recipient.root).await;

    let mut fetches = Vec::new();
    for _ in 0..MORE_REQUESTS_THAN_ONE_GRANT_MAY_START {
        fetches.push(app.fetch(&recipient.grant_token, "").await);
    }

    // The rate refills while the fetches run, which can let one more through.
    assert!(count_rate_limited(&fetches) >= 15);
    let from_the_other_app = app.fetch(&other_app, "").await;
    assert_eq!(from_the_other_app.status, StatusCode::OK);
    // Acknowledgments have a rate of their own.
    let acknowledgment = app.acknowledge(&recipient.grant_token, &[]).await;
    assert_ne!(acknowledgment.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_app_that_acknowledges_too_often_is_limited_and_can_still_fetch() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    let pending = app.pending(&recipient).await;

    let mut acknowledgments = Vec::new();
    for _ in 0..MORE_REQUESTS_THAN_ONE_GRANT_MAY_START {
        acknowledgments.push(app.acknowledge(&recipient.grant_token, &pending).await);
    }

    assert!(count_rate_limited(&acknowledgments) >= 15);
    let fetch = app.fetch(&recipient.grant_token, "").await;
    assert_eq!(fetch.status, StatusCode::OK);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_revoked_grant_can_no_longer_fetch() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;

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
async fn the_sender_comes_only_from_the_grant() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    let mut forged = ping(&recipient, "s1", "x");
    forged["sender"] = json!(Keypair::random().public_key().z32());

    let response = app.send_ping(&sender, &forged).await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), "invalid_request");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn users_cannot_fetch_or_acknowledge_other_users_pings() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    let other = app.sign_up_recipient().await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    let pending = app.pending(&recipient).await;

    assert!(app.pending(&other).await.is_empty());
    let ack = app.acknowledge(&other.grant_token, &pending).await;
    assert_eq!(ack.status, StatusCode::NO_CONTENT);
    assert_eq!(app.pending(&recipient).await.len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_second_ping_to_an_inbox_replaces_the_first_and_an_outdated_acknowledgment_keeps_it() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "first")).await;
    let first = app.pending(&recipient).await;

    send_ok(&app, &sender, &ping(&recipient, "s1", "second")).await;
    app.acknowledge(&recipient.grant_token, &first).await;

    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["payload"], "second");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn pings_are_returned_oldest_first_up_to_the_limit() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    for payload in ["first", "second", "third"] {
        send_ok(&app, &TestSender::new(), &ping(&recipient, "s1", payload)).await;
    }

    let response = app.fetch(&recipient.grant_token, "limit=2").await;

    assert_eq!(payloads_of(&response.body), ["first", "second"]);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn invalid_sends_and_fetches_are_rejected() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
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
        // A recipient is the key alone, not a URL that contains it.
        (
            json!({ "path": inbox_path("s1"), "recipient": format!("pubky://{}", recipient.identity()), "payload": "x" }),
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
        let response = app.send_ping(&sender, &body).await;
        assert_eq!(response.status, status, "{body}");
        assert_eq!(response.error_code(), code, "{body}");
    }
    // The signed ping is an object, also where its fields would fit an array.
    let ping_as_array = json!([inbox_path("s1"), recipient.identity()]);
    let response = app.send_ping(&sender, &ping_as_array).await;
    assert_eq!(response.error_code(), "invalid_request");
    // So is the request body.
    let request = sender.send_request(&app.homeserver(), &ping(&recipient, "s1", "x"));
    let request_as_array = json!([request["grant"], request["pop"]]);
    let response = app.post_send_request(&request_as_array).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.error_code(), "invalid_request");

    for parameters in [
        "limit=0",
        "limit=101",
        "wait=26",
        "other=1",
        "after=abc",
        "after=-1",
    ] {
        let response = app.fetch(&recipient.grant_token, parameters).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{parameters}");
        assert_eq!(response.error_code(), "invalid_request", "{parameters}");
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn invalid_acknowledgments_are_rejected() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    let entry = json!({
        "sender": sender.identity(),
        "path": inbox_path("s1"),
        "revision": "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b",
    });
    let with = |field: &str, value: Value| {
        let mut changed = entry.clone();
        changed[field] = value;
        changed
    };
    let mut oversized_with_bad_path = vec![entry.clone(); 100];
    oversized_with_bad_path.push(with("path", json!("/pub/test.app/s1/file")));
    let cases = [
        (json!([]), "invalid_request"),
        (json!(vec![entry.clone(); 101]), "invalid_request"),
        (json!(oversized_with_bad_path), "invalid_request"),
        (json!([with("sender", json!("alice"))]), "invalid_request"),
        (
            json!([with("sender", json!(format!("pk:{}", sender.identity())))]),
            "invalid_request",
        ),
        (json!([with("revision", json!("1"))]), "invalid_request"),
        (
            json!([with(
                "revision",
                json!("{1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b}")
            )]),
            "invalid_request",
        ),
        (json!([with("extra", json!(1))]), "invalid_request"),
        // An entry is an object, also where its fields would fit an array.
        (
            json!([[sender.identity(), inbox_path("s1"), entry["revision"]]]),
            "invalid_request",
        ),
        (
            json!([with("path", json!("/pub/test.app/s1/file"))]),
            "invalid_path",
        ),
    ];

    for (pings, code) in cases {
        let response = app
            .request(
                Method::POST,
                "/inbox/pings/ack",
                Some(&recipient.grant_token),
                Some(&json!({ "pings": pings })),
            )
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{pings}");
        assert_eq!(response.error_code(), code, "{pings}");
    }
    // The request body is an object too.
    let body_as_array = app
        .request(
            Method::POST,
            "/inbox/pings/ack",
            Some(&recipient.grant_token),
            Some(&json!([[entry]])),
        )
        .await;
    assert_eq!(body_as_array.status, StatusCode::BAD_REQUEST);
    assert_eq!(body_as_array.error_code(), "invalid_request");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_requested_ttl_is_capped_at_the_maximum() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;

    let accepted = send_ok(
        &app,
        &sender,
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
    app.create_inbox(&recipient, &inbox_path("s2")).await;
    let first = TestSender::new();
    let second = TestSender::new();
    let third = TestSender::new();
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
async fn a_send_to_a_full_inbox_measures_it_without_waiting_for_a_query_slot() {
    let app = TestApp::with_inbox_config(|inbox| inbox.max_pending_per_inbox = 1).await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    let new_ping = ping(&recipient, "s1", "x");
    let full_inboxes_measured = || {
        let text = app.context.metrics.render().unwrap();
        text.lines()
            .find(|line| line.starts_with("inbox_full_inbox_origins_count{"))
            .and_then(|line| line.rsplit(' ').next())
            .map_or(0, |count| count.parse::<u64>().unwrap())
    };

    // While fetches and acknowledgments use every query slot, a send is
    // answered at once and the inbox goes unmeasured.
    let inbox = app.context.inbox.as_ref().unwrap();
    let busy_query_slots =
        join_all((0..POOL_CONNECTIONS / 4).map(|_| inbox.query_slots.acquire())).await;
    let send = async { app.send_ping(&TestSender::new(), &new_ping).await };
    let full = tokio::time::timeout(QUERY_SLOT_TIMEOUT / 2, send)
        .await
        .expect("the send is answered without waiting for a query slot");
    assert_eq!(full.error_code(), "inbox_full");
    assert_eq!(full_inboxes_measured(), 0);

    drop(busy_query_slots);
    let full = app.send_ping(&TestSender::new(), &new_ping).await;
    assert_eq!(full.error_code(), "inbox_full");
    assert_eq!(full_inboxes_measured(), 1);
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
    let (sender, recipient) = sender_and_recipient(&app).await;
    for name in ["s2", "s3"] {
        app.create_inbox(&recipient, &inbox_path(name)).await;
    }
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender, &ping(&recipient, "s2", "x")).await;

    let full = app.send_ping(&sender, &ping(&recipient, "s3", "x")).await;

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
    let sender = TestSender::new();
    let other_sender = TestSender::new();
    for name in ["a", "b", "c", "d", "e"] {
        app.create_inbox(&recipient, &inbox_path(name)).await;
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
async fn a_sender_holds_at_most_the_sender_limit_across_recipients() {
    let app = TestApp::with_inbox_config(|inbox| inbox.max_pending_per_sender = 2).await;
    let sender = TestSender::new();
    let first_recipient = app.sign_up_recipient().await;
    let second_recipient = app.sign_up_recipient().await;
    app.create_inbox(&first_recipient, &inbox_path("s2")).await;
    send_ok(&app, &sender, &ping(&first_recipient, "s1", "x")).await;
    send_ok(&app, &sender, &ping(&second_recipient, "s1", "x")).await;

    let limited = app
        .send_ping(&sender, &ping(&first_recipient, "s2", "x"))
        .await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "sender_limit");
    assert_eq!(limited.retry_after(), 60);
    // Another sender has its own limit.
    send_ok(&app, &TestSender::new(), &ping(&first_recipient, "s2", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_full_homeserver_rejects_new_pings_but_accepts_replacements() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_total = 1;
        // No other limit may exceed the homeserver's.
        inbox.max_pending_per_recipient = 1;
        inbox.max_pending_per_inbox = 1;
        inbox.max_pending_per_origin_ip = 1;
        inbox.max_pending_per_sender = 1;
    })
    .await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;

    // The homeserver's limit is reported before the others this ping exceeds.
    let rejected = app
        .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
        .await;

    assert_eq!(rejected.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(rejected.error_code(), "service_capacity_exceeded");
    assert_eq!(rejected.retry_after(), 60);
    send_ok(&app, &sender, &ping(&recipient, "s1", "replacement")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_replacement_stays_charged_to_the_network_the_ping_was_first_sent_from() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_sender = 1;
        inbox.max_pending_per_origin_ip = 1;
    })
    .await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    let first_network = "198.51.100.7";
    let second_network = "198.51.100.8";
    let sent = app
        .send_ping_from(first_network, &sender, &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);

    let replaced = app
        .send_ping_from(second_network, &sender, &ping(&recipient, "s1", "newer"))
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);

    // Had the replacement moved the charge, the first network would be free
    // again and the second one full.
    let from_first_network = app
        .send_ping_from(
            first_network,
            &TestSender::new(),
            &ping(&recipient, "s1", "x"),
        )
        .await;
    assert_eq!(from_first_network.error_code(), "ip_limit");
    let from_second_network = app
        .send_ping_from(
            second_network,
            &TestSender::new(),
            &ping(&recipient, "s1", "x"),
        )
        .await;
    assert_eq!(
        from_second_network.status,
        StatusCode::OK,
        "{}",
        from_second_network.body
    );
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_network_found_at_its_limit_can_replace_but_stays_rejected_for_a_moment() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_sender = 1;
        inbox.max_pending_per_origin_ip = 2;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let full_network = "198.51.100.7";
    let new_ping_from = |client_ip: &'static str| {
        let ping = ping(&recipient, "s1", "x");
        let app = &app;
        async move {
            app.send_ping_from(client_ip, &TestSender::new(), &ping)
                .await
        }
    };
    let sender = TestSender::new();
    let sent = app
        .send_ping_from(full_network, &sender, &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let sent = new_ping_from(full_network).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);

    // This new ping is counted, which finds the network at its limit.
    let found_full = new_ping_from(full_network).await;
    assert_eq!(found_full.error_code(), "ip_limit");

    // A replacement is never checked against the limits.
    let replaced = app
        .send_ping_from(full_network, &sender, &ping(&recipient, "s1", "newer"))
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);

    // The network has room again, but new pings from it aren't counted again
    // yet.
    let pending = app.pending(&recipient).await;
    app.acknowledge(&recipient.grant_token, &pending).await;
    assert_eq!(app.count_rows("inbox_pings").await, 0);
    let still_rejected = new_ping_from(full_network).await;
    assert_eq!(still_rejected.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(still_rejected.error_code(), "ip_limit");

    let from_another_network = new_ping_from("198.51.100.8").await;
    assert_eq!(
        from_another_network.status,
        StatusCode::OK,
        "{}",
        from_another_network.body
    );
}

/// Acknowledges every pending ping in the recipient's inbox `name`.
async fn acknowledge_all(app: &TestApp, recipient: &TestRecipient, name: &str) {
    let pending = app
        .fetch_path(&recipient.grant_token, &inbox_path(name), "")
        .await;
    let pings = pending.body["pings"].as_array().unwrap();
    let acknowledged = app.acknowledge(&recipient.grant_token, pings).await;
    assert_eq!(acknowledged.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_recipient_found_full_takes_replacements_but_stays_full_for_a_moment() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_inbox = 1;
        inbox.max_pending_per_recipient = 2;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    for name in ["s2", "s3"] {
        app.create_inbox(&recipient, &inbox_path(name)).await;
    }
    let sender = TestSender::new();
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &TestSender::new(), &ping(&recipient, "s2", "x")).await;
    let new_ping_to_an_empty_inbox = || async {
        app.send_ping(&TestSender::new(), &ping(&recipient, "s3", "x"))
            .await
    };

    // This new ping is counted, which finds the recipient at its limit.
    let found_full = new_ping_to_an_empty_inbox().await;
    assert_eq!(found_full.error_code(), "inbox_full");

    send_ok(&app, &sender, &ping(&recipient, "s1", "replacement")).await;

    // The recipient has room again, but isn't counted again yet.
    for name in ["s1", "s2"] {
        acknowledge_all(&app, &recipient, name).await;
    }
    assert_eq!(app.count_rows("inbox_pings").await, 0);
    let still_rejected = new_ping_to_an_empty_inbox().await;
    assert_eq!(still_rejected.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(still_rejected.error_code(), "inbox_full");

    let other_recipient = app.sign_up_recipient().await;
    send_ok(&app, &TestSender::new(), &ping(&other_recipient, "s1", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_inbox_found_full_stays_full_for_a_moment_and_other_inboxes_take_pings() {
    let app = TestApp::with_inbox_config(|inbox| inbox.max_pending_per_inbox = 1).await;
    let recipient = app.sign_up_recipient().await;
    app.create_inbox(&recipient, &inbox_path("s2")).await;
    send_ok(&app, &TestSender::new(), &ping(&recipient, "s1", "x")).await;

    // This new ping is counted, which finds the inbox at its limit.
    let found_full = app
        .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(found_full.error_code(), "inbox_full");

    // The inbox has room again, but isn't counted again yet.
    acknowledge_all(&app, &recipient, "s1").await;
    let still_rejected = app
        .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(still_rejected.error_code(), "inbox_full");

    send_ok(&app, &TestSender::new(), &ping(&recipient, "s2", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_origin_found_at_its_share_of_an_inbox_stays_rejected_there_for_a_moment() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_origin_ip_per_inbox = 1;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let origin = "198.51.100.7";
    let new_ping_from = |client_ip: &'static str| {
        let ping = ping(&recipient, "s1", "x");
        let app = &app;
        async move {
            app.send_ping_from(client_ip, &TestSender::new(), &ping)
                .await
        }
    };
    let sent = new_ping_from(origin).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);

    // This new ping is counted, which finds the origin at its share.
    let found_at_its_share = new_ping_from(origin).await;
    assert_eq!(found_at_its_share.error_code(), "ip_limit");

    // The origin has room in the inbox again, but isn't counted again yet.
    acknowledge_all(&app, &recipient, "s1").await;
    let still_rejected = new_ping_from(origin).await;
    assert_eq!(still_rejected.error_code(), "ip_limit");

    let from_another_origin = new_ping_from("198.51.100.8").await;
    assert_eq!(
        from_another_origin.status,
        StatusCode::OK,
        "{}",
        from_another_origin.body
    );
}

/// A count reports the sender's limit before the others. If only the
/// reported limit were remembered, a sender at its own limit could have a
/// full inbox counted again with every ping.
#[tokio::test]
#[pubky_test_utils::test]
async fn a_full_inbox_is_remembered_also_when_the_count_reports_the_senders_limit() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_sender = 1;
        inbox.max_pending_per_inbox = 1;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let other_recipient = app.sign_up_recipient().await;
    send_ok(&app, &TestSender::new(), &ping(&recipient, "s1", "x")).await;
    let sender_at_its_limit = TestSender::new();
    send_ok(
        &app,
        &sender_at_its_limit,
        &ping(&other_recipient, "s1", "x"),
    )
    .await;

    let counted = app
        .send_ping(&sender_at_its_limit, &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(counted.error_code(), "sender_limit");

    // The inbox has room again, and another sender still finds it full.
    acknowledge_all(&app, &recipient, "s1").await;
    let from_another_sender = app
        .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(from_another_sender.error_code(), "inbox_full");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_full_inbox_is_measured_once_however_many_pings_it_rejects_in_a_moment() {
    let app = TestApp::with_inbox_config(|inbox| inbox.max_pending_per_inbox = 1).await;
    let recipient = app.sign_up_recipient().await;
    send_ok(&app, &TestSender::new(), &ping(&recipient, "s1", "x")).await;

    for _ in 0..3 {
        let rejected = app
            .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
            .await;
        assert_eq!(rejected.error_code(), "inbox_full");
    }

    let text = app.context.metrics.render().unwrap();
    let measurements = text
        .lines()
        .find(|line| line.starts_with("inbox_full_inbox_origins_count{"))
        .and_then(|line| line.rsplit(' ').next());
    assert_eq!(measurements, Some("1"), "{text}");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_networks_of_one_ipv6_site_share_16_times_one_networks_allowance() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_sender = 1;
        inbox.max_pending_per_origin_ip = 1;
    })
    .await;
    let recipient = app.sign_up_recipient().await;
    let ping = ping(&recipient, "s1", "x");
    // Each /64 of the /48 `2001:db8:1::/48` holds its one ping.
    let network_of_the_site = |number: u32| format!("2001:db8:1:{number:x}::1");
    for number in 0..16 {
        let sent = app
            .send_ping_from(&network_of_the_site(number), &TestSender::new(), &ping)
            .await;
        assert_eq!(sent.status, StatusCode::OK, "{number}: {}", sent.body);
    }

    // A network that holds nothing is rejected, because its site is full.
    let from_the_full_site = app
        .send_ping_from(&network_of_the_site(16), &TestSender::new(), &ping)
        .await;
    assert_eq!(from_the_full_site.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(from_the_full_site.error_code(), "ip_limit");

    let from_another_site = app
        .send_ping_from("2001:db8:2::1", &TestSender::new(), &ping)
        .await;
    assert_eq!(
        from_another_site.status,
        StatusCode::OK,
        "{}",
        from_another_site.body
    );
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sender_can_send_only_so_fast_replacements_included() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    for _ in 0..10 {
        send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    }

    let limited = app.send_ping(&sender, &ping(&recipient, "s1", "x")).await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.error_code(), "rate_limited");
}

/// Expires every stored ping, as if its TTL had passed.
async fn expire_all_pings(app: &TestApp) {
    sqlx::query("UPDATE inbox_pings SET expires_at = now() - interval '1 second'")
        .execute(app.context.sql_db.pool())
        .await
        .unwrap();
}

/// An app whose inboxes hold one ping each, with one pending ping of a new
/// sender in a new recipient's inbox that has just expired.
async fn app_with_an_expired_ping_in_a_full_inbox() -> (TestApp, TestRecipient) {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_inbox = 1;
        inbox.max_pending_per_origin_ip_per_inbox = 1;
    })
    .await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    expire_all_pings(&app).await;
    (app, recipient)
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_expired_ping_is_hidden_at_once_but_keeps_its_place_until_it_is_deleted() {
    let (app, recipient) = app_with_an_expired_ping_in_a_full_inbox().await;

    assert!(app.pending(&recipient).await.is_empty());
    // Otherwise senders could store pings that expire at once faster than
    // cleanup deletes them.
    let another_ping = app
        .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
        .await;
    assert_eq!(another_ping.error_code(), "inbox_full");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_expired_ping_that_cleanup_deleted_frees_its_place() {
    let (app, recipient) = app_with_an_expired_ping_in_a_full_inbox().await;

    delete_expired_pings(app.context.sql_db.pool())
        .await
        .unwrap();

    send_ok(&app, &TestSender::new(), &ping(&recipient, "s1", "x")).await;
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sender_whose_ping_expired_can_send_again_to_the_same_inbox() {
    let app = TestApp::with_inbox_config(|inbox| {
        inbox.max_pending_per_sender = 1;
        inbox.max_pending_per_inbox = 1;
        inbox.max_pending_per_origin_ip_per_inbox = 1;
    })
    .await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "first")).await;
    expire_all_pings(&app).await;

    // The new ping takes the row of the expired one, so that row doesn't
    // count against the limits it would otherwise have reached.
    send_ok(&app, &sender, &ping(&recipient, "s1", "second")).await;

    let pending = app.pending(&recipient).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["payload"], "second");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_wakes_when_a_ping_arrives() {
    let app = Arc::new(TestApp::new().await);
    let (sender, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);

    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "wait=20").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "the fetch waits for a ping");
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;

    let response = tokio::time::timeout(WELL_BEFORE_THE_WAIT_ENDS, waiting)
        .await
        .expect("the notification wakes the fetch")
        .unwrap();
    assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_checks_again_when_a_check_crosses_the_wait_deadline() {
    let app = Arc::new(TestApp::new().await);
    let recipient = app.sign_up_recipient().await;
    delay_inbox_ping_queries(&app).await;
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let grant_token = recipient.grant_token.clone();
        async move { app.fetch(&grant_token, "wait=2").await }
    });
    wait_for_fetch_query(&app).await;
    store_ping_in_real_table(&app, &recipient).await;

    let response = tokio::time::timeout(Duration::from_secs(6), waiting)
        .await
        .expect("the follow-up check finishes the fetch")
        .unwrap();
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert_eq!(paths_of(&response.body), [inbox_path(DEFAULT_INBOX)]);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_rechecks_its_session_after_a_check_crosses_the_wait_deadline() {
    let app = Arc::new(TestApp::new().await);
    let recipient = app.sign_up_recipient().await;
    delay_inbox_ping_queries(&app).await;
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let grant_token = recipient.grant_token.clone();
        async move { app.fetch(&grant_token, "wait=2").await }
    });
    wait_for_fetch_query(&app).await;
    store_ping_in_real_table(&app, &recipient).await;

    let revocation = app
        .request(
            Method::DELETE,
            "/auth/grant/session",
            Some(&recipient.grant_token),
            None,
        )
        .await;
    assert!(revocation.status.is_success(), "{}", revocation.body);

    let response = tokio::time::timeout(Duration::from_secs(6), waiting)
        .await
        .expect("the follow-up check finishes the fetch")
        .unwrap();
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_rechecks_its_session_when_a_non_empty_check_crosses_the_wait_deadline() {
    let app = Arc::new(TestApp::new().await);
    let recipient = app.sign_up_recipient().await;
    delay_inbox_ping_queries(&app).await;
    store_ping_in_real_table(&app, &recipient).await;
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let grant_token = recipient.grant_token.clone();
        async move { app.fetch(&grant_token, "wait=2").await }
    });
    wait_for_fetch_query(&app).await;

    let revocation = app
        .request(
            Method::DELETE,
            "/auth/grant/session",
            Some(&recipient.grant_token),
            None,
        )
        .await;
    assert!(revocation.status.is_success(), "{}", revocation.body);

    let response = tokio::time::timeout(Duration::from_secs(4), waiting)
        .await
        .expect("the first check finishes the fetch")
        .unwrap();
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_finds_a_ping_whose_notification_was_lost_when_its_wait_ends() {
    let app = Arc::new(TestApp::new().await);
    let recipient = Arc::new(app.sign_up_recipient().await);
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "wait=3").await }
    });
    // Long enough for the fetch to have made its first check, also when
    // many tests run at once and its session lookup is slow.
    tokio::time::sleep(Duration::from_secs(1)).await;

    app.store_ping_without_notification(&recipient).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !waiting.is_finished(),
        "the fetch made its first check before the ping, and nothing woke it"
    );

    let response = waiting.await.unwrap();
    assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_lost_listener_connection_wakes_the_waiting_fetches() {
    let app = Arc::new(TestApp::new().await);
    let recipient = Arc::new(app.sign_up_recipient().await);
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "wait=20").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    app.store_ping_without_notification(&recipient).await;
    assert!(!waiting.is_finished(), "nothing woke the fetch");

    let listeners_ended: i64 = sqlx::query_scalar(
        "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN %'",
    )
    .fetch_one(app.context.sql_db.pool())
    .await
    .unwrap();
    assert!(listeners_ended >= 1, "the inbox's listener was connected");

    let response = tokio::time::timeout(WELL_BEFORE_THE_WAIT_ENDS, waiting)
        .await
        .expect("the reconnected listener wakes the fetch")
        .unwrap();
    assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_times_out_with_an_empty_list() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;

    let response = app.fetch(&recipient.grant_token, "wait=1").await;

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["pings"], json!([]));
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_of_a_revoked_grant_gets_no_pings() {
    let app = Arc::new(TestApp::new().await);
    let (sender, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "wait=20").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    app.request(
        Method::DELETE,
        "/auth/grant/session",
        Some(&recipient.grant_token),
        None,
    )
    .await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;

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
        async move { app.fetch(&recipient.grant_token, "wait=25").await }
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
async fn a_waiting_fetch_beyond_the_apps_limit_is_rejected_after_it_checked_its_inbox() {
    let app = Arc::new(TestApp::new().await);
    let (sender, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    app.create_inbox(&recipient, &inbox_path("s2")).await;
    send_ok(&app, &sender, &ping(&recipient, "s2", "x")).await;
    let polls: Vec<_> = (0..MAX_LONG_POLLS_PER_GRANT)
        .map(|_| {
            let app = Arc::clone(&app);
            let recipient = Arc::clone(&recipient);
            tokio::spawn(async move { app.fetch(&recipient.grant_token, "wait=20").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let on_an_empty_inbox = app.fetch(&recipient.grant_token, "wait=20").await;
    let on_an_inbox_with_a_ping = app
        .fetch_path(&recipient.grant_token, &inbox_path("s2"), "wait=20")
        .await;

    assert_eq!(on_an_empty_inbox.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(on_an_empty_inbox.error_code(), "rate_limited");
    assert_eq!(
        on_an_empty_inbox.retry_after(),
        LONG_POLL_RETRY_AFTER.as_secs()
    );
    // A receive loop without a place still gets its pings, by trying again.
    assert_eq!(paths_of(&on_an_inbox_with_a_ping.body), [inbox_path("s2")]);
    // The rejected fetches ended none of the waiting ones.
    assert!(polls.iter().all(|poll| !poll.is_finished()));
    app.shutdown.cancel();
    for poll in polls {
        poll.await.unwrap();
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_that_a_ping_to_another_inbox_wakes_keeps_waiting() {
    let app = Arc::new(TestApp::new().await);
    let (sender, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    app.create_inbox(&recipient, &inbox_path("s2")).await;
    let waiting_on_s1 = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move { app.fetch(&recipient.grant_token, "wait=20").await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    send_ok(
        &app,
        &sender,
        &ping(&recipient, "s2", "for the other inbox"),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !waiting_on_s1.is_finished(),
        "the ping isn't in the fetch's inbox"
    );

    send_ok(&app, &sender, &ping(&recipient, "s1", "for this inbox")).await;
    let response = tokio::time::timeout(WELL_BEFORE_THE_WAIT_ENDS, waiting_on_s1)
        .await
        .expect("the fetch is still subscribed, and its own ping wakes it")
        .unwrap();
    assert_eq!(paths_of(&response.body), [inbox_path("s1")]);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn woken_fetches_of_one_recipient_wait_for_each_other_not_for_a_query_slot() {
    let app = Arc::new(TestApp::new().await);
    let (sender, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    let pool = app.context.sql_db.pool();
    let waiting: Vec<_> = (0..4)
        .map(|_| {
            let app = Arc::clone(&app);
            let recipient = Arc::clone(&recipient);
            tokio::spawn(async move { app.fetch(&recipient.grant_token, "wait=20").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    // A lock on the pings table stalls the check of the first woken fetch,
    // which then keeps the query slot.
    let mut table_lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE inbox_pings IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *table_lock)
        .await
        .unwrap();

    // Wakes the recipient's fetches like a ping to another of their inboxes:
    // none of them finds anything.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PING_CHANNEL)
        .bind(recipient.identity())
        .execute(pool)
        .await
        .unwrap();

    // A fetch that waited in line for the query slot would give up by now.
    tokio::time::sleep(QUERY_SLOT_TIMEOUT + Duration::from_secs(2)).await;
    let gave_up = waiting.iter().filter(|fetch| fetch.is_finished()).count();
    assert_eq!(gave_up, 0, "only one of the woken fetches is in line");

    // Once the lock is gone, they check one after another, and still
    // receive the next ping.
    table_lock.rollback().await.unwrap();
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    for fetch in waiting {
        let response = tokio::time::timeout(WELL_BEFORE_THE_WAIT_ENDS, fetch)
            .await
            .expect("the ping wakes the fetch")
            .unwrap();
        assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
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
    let recipient = disabled.sign_up_recipient().await;
    let send = disabled
        .send_ping(&TestSender::new(), &ping(&recipient, "s1", "x"))
        .await;
    assert!(send.status.is_client_error(), "{}", send.status);
    assert_eq!(disabled.count_rows("inbox_pings").await, 0);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn fetches_stalled_by_the_database_leave_connections_for_other_requests() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let pool = app.context.sql_db.pool();
    let fetch_count = POOL_CONNECTIONS as usize;
    let query_slots = fetch_count / 4;
    // A lock on the pings table stalls the query of every fetch.
    let mut table_lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE inbox_pings IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *table_lock)
        .await
        .unwrap();

    let fetches = join_all((0..fetch_count).map(|_| app.fetch(&recipient.grant_token, "")));
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The stalled fetches hold only their share of the pool, so a query
        // that doesn't touch the pings still gets a connection at once.
        let other_query = sqlx::query("SELECT count(*) FROM users").execute(pool);
        tokio::time::timeout(Duration::from_secs(1), other_query)
            .await
            .expect("a connection is free")
            .unwrap();
        // The fetches without a query slot give up before the lock is gone.
        // They start to wait for a slot only after their session is looked
        // up, which takes a while when many tests run at once.
        tokio::time::sleep(QUERY_SLOT_TIMEOUT + Duration::from_secs(2)).await;
        table_lock.rollback().await.unwrap();
    };
    let (responses, ()) = tokio::join!(fetches, meanwhile);

    let answered = responses
        .iter()
        .filter(|response| response.status == StatusCode::OK);
    let gave_up: Vec<_> = responses
        .iter()
        .filter(|response| response.error_code() == "storage_unavailable")
        .collect();
    assert_eq!(answered.count(), query_slots);
    assert_eq!(gave_up.len(), fetch_count - query_slots);
    // They tell the client to wait, so that retries don't keep the stalled
    // database busy.
    for response in gave_up {
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.retry_after(),
            u64::from(STORAGE_RETRY_AFTER_SECONDS)
        );
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn cancelled_fetches_stalled_by_the_database_leave_the_homeservers_connections_free() {
    let app = TestApp::new().await;
    let pool = app.context.sql_db.pool();
    let pool_size = pool.options().get_max_connections() as usize;
    // One recipient a round, so that none fetches more often than one may.
    let mut recipients = Vec::new();
    for _ in 0..pool_size {
        recipients.push(app.sign_up_recipient().await);
    }
    // A lock on the pings table stalls the query of every fetch.
    let mut table_lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE inbox_pings IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *table_lock)
        .await
        .unwrap();

    // Clients give up and retry. A cancelled fetch frees its query slot at
    // once, but its connection stays busy until its statement ends, so every
    // round takes more connections.
    for recipient in &recipients {
        let fetches = join_all((0..pool_size).map(|_| app.fetch(&recipient.grant_token, "")));
        let cancelled = tokio::time::timeout(Duration::from_millis(200), fetches).await;
        assert!(cancelled.is_err(), "the fetches are stalled");
    }

    // They are connections of the inbox's own pool, so a query that doesn't
    // touch the pings still gets one of the homeserver's at once.
    let other_query = sqlx::query("SELECT count(*) FROM users").execute(pool);
    tokio::time::timeout(Duration::from_secs(1), other_query)
        .await
        .expect("a connection is free")
        .unwrap();
    table_lock.rollback().await.unwrap();
}

#[tokio::test]
#[pubky_test_utils::test]
async fn postgresql_cancels_inbox_statements_that_run_too_long() {
    let app = TestApp::new().await;
    let inbox = app.context.inbox.as_ref().unwrap();

    let timeout_ms: String =
        sqlx::query_scalar("SELECT setting FROM pg_settings WHERE name = 'statement_timeout'")
            .fetch_one(&inbox.db)
            .await
            .unwrap();

    assert_eq!(timeout_ms, STATEMENT_TIMEOUT.as_millis().to_string());
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_inbox_starts_while_the_pings_table_is_locked() {
    let (context, db) = crate::client_server::inbox::test_database().await;
    // Stalls every query on the pings table, as a long count or a migration
    // on a large table would.
    let mut table_lock = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE inbox_pings IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *table_lock)
        .await
        .unwrap();

    let start = Inbox::start(
        &db,
        &context.keypair,
        &context.config_toml.inbox,
        &context.metrics,
    );
    let started = tokio::time::timeout(Duration::from_secs(5), start).await;

    assert!(
        started
            .expect("starting doesn't wait for the table")
            .is_ok(),
        "the inbox starts"
    );
    table_lock.rollback().await.unwrap();
}

#[tokio::test]
#[pubky_test_utils::test]
async fn the_metrics_report_pending_pings_and_their_limit() {
    let app = TestApp::with_inbox_config(|inbox| inbox.max_pending_total = 12_345).await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;

    let text = app.context.metrics.render().unwrap();

    let sample = |name: &str| {
        text.lines()
            .find(|line| line.starts_with(&format!("{name}{{")))
            .and_then(|line| line.rsplit(' ').next())
            .unwrap_or_else(|| panic!("no {name} in:\n{text}"))
            .to_owned()
    };
    assert_eq!(sample("inbox_pending_pings"), "1");
    assert_eq!(sample("inbox_pending_pings_limit"), "12345");
    assert_eq!(sample("inbox_pings_sent_total"), "1");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_ping_can_have_no_payload() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;

    send_ok(
        &app,
        &sender,
        &json!({ "path": inbox_path("s1"), "recipient": recipient.identity() }),
    )
    .await;

    let pending = app.pending(&recipient).await;
    assert_eq!(pending[0]["payload"], Value::Null);
    let empty = app
        .send_ping(
            &sender,
            &json!({ "path": inbox_path("s1"), "recipient": recipient.identity(), "payload": "" }),
        )
        .await;
    assert_eq!(empty.error_code(), "invalid_payload", "empty is not absent");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_sender_can_only_send_to_inboxes_its_grant_may_write() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let sender = TestSender::with_capabilities(vec![
        Capability::read_write("/pub/test.app/").unwrap(),
        Capability::read("/pub/other.app/").unwrap(),
    ]);

    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    for path in ["/pub/other.app/.inbox", "/priv/test.app/.inbox"] {
        app.create_inbox(&recipient, path).await;
        let rejected = app
            .send_ping(
                &sender,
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
async fn an_app_fetches_only_from_the_inboxes_its_grant_may_read() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    let in_a_readable_directory = "/pub/test.app/a/.inbox";
    let a_readable_file = "/priv/test.app/c/.inbox";
    let in_a_write_only_directory = "/pub/other.app/b/.inbox";
    // Shares a prefix with the readable directory, but isn't inside it.
    let next_to_the_readable_directory = "/pub/test.app_evil/d/.inbox";
    let inboxes = [
        in_a_readable_directory,
        a_readable_file,
        in_a_write_only_directory,
        next_to_the_readable_directory,
    ];
    for path in inboxes {
        app.create_inbox(&recipient, path).await;
        send_ok(
            &app,
            &sender,
            &json!({ "path": path, "recipient": recipient.identity() }),
        )
        .await;
    }
    let scoped = app
        .grant_session_with(
            &recipient.root,
            vec![
                Capability::read("/pub/test.app/").unwrap(),
                Capability::read(a_readable_file).unwrap(),
                Capability::write("/pub/other.app/").unwrap(),
            ],
        )
        .await;

    for path in [in_a_readable_directory, a_readable_file] {
        let fetched = app.fetch_path(&scoped, path, "").await;
        assert_eq!(paths_of(&fetched.body), [path]);
    }
    for path in [in_a_write_only_directory, next_to_the_readable_directory] {
        let rejected = app.fetch_path(&scoped, path, "").await;
        assert_eq!(rejected.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(rejected.error_code(), "path_not_permitted", "{path}");
    }
}

#[tokio::test]
#[pubky_test_utils::test]
async fn an_app_can_only_acknowledge_pings_its_grant_may_write() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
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
            tokio::spawn(async move { app.fetch(&recipient.grant_token, "wait=20").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;

    let other = tokio::spawn({
        let app = Arc::clone(&app);
        async move { app.fetch(&other_app, "wait=1").await }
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
async fn a_ping_needs_a_created_inbox_and_deleting_it_deletes_its_pings() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;

    let missing = app.send_ping(&sender, &ping(&recipient, "s2", "x")).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error_code(), "inbox_not_found");

    app.create_inbox(&recipient, &inbox_path("s2")).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender, &ping(&recipient, "s2", "x")).await;
    // Rewriting a marker keeps the inbox's pings.
    app.create_inbox(&recipient, &inbox_path("s2")).await;
    assert_eq!(app.count_rows("inbox_pings").await, 2);

    app.delete_inbox(&recipient, &inbox_path("s2")).await;

    let paths: Vec<Value> = app
        .pending(&recipient)
        .await
        .iter()
        .map(|ping| ping["path"].clone())
        .collect();
    assert_eq!(paths, [json!(inbox_path("s1"))]);
    assert_eq!(app.count_rows("inbox_pings").await, 1);
    let deleted = app.send_ping(&sender, &ping(&recipient, "s2", "x")).await;
    assert_eq!(deleted.error_code(), "inbox_not_found");
}

#[tokio::test]
#[pubky_test_utils::test]
async fn deleting_a_user_deletes_the_pings_to_them() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;

    sqlx::query("DELETE FROM users WHERE public_key = $1")
        .bind(recipient.identity())
        .execute(app.context.sql_db.pool())
        .await
        .unwrap();

    assert_eq!(app.count_rows("inbox_pings").await, 0);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_after_a_cursor_returns_only_newer_pings() {
    let app = TestApp::new().await;
    let recipient = app.sign_up_recipient().await;
    let first_sender = TestSender::new();
    send_ok(&app, &first_sender, &ping(&recipient, "s1", "first")).await;
    for payload in ["second", "third"] {
        send_ok(&app, &TestSender::new(), &ping(&recipient, "s1", payload)).await;
    }
    let first_page = app.fetch(&recipient.grant_token, "limit=2").await;
    assert_eq!(payloads_of(&first_page.body), ["first", "second"]);
    let cursor = first_page.body["pings"][1]["cursor"].as_str().unwrap();

    // Nothing was acknowledged, and the fetch still moves on.
    let second_page = app
        .fetch(&recipient.grant_token, &format!("after={cursor}"))
        .await;
    assert_eq!(payloads_of(&second_page.body), ["third"]);

    // A replaced ping moves behind the cursor, so the client sees the new
    // version.
    send_ok(&app, &first_sender, &ping(&recipient, "s1", "newer")).await;
    let cursor = second_page.body["pings"][0]["cursor"].as_str().unwrap();
    let third_page = app
        .fetch(&recipient.grant_token, &format!("after={cursor}"))
        .await;
    assert_eq!(payloads_of(&third_page.body), ["newer"]);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_waiting_fetch_after_a_cursor_wakes_only_for_newer_pings() {
    let app = Arc::new(TestApp::new().await);
    let (sender, recipient) = sender_and_recipient(&app).await;
    let recipient = Arc::new(recipient);
    send_ok(&app, &sender, &ping(&recipient, "s1", "seen")).await;
    let cursor = app.pending(&recipient).await[0]["cursor"]
        .as_str()
        .unwrap()
        .to_owned();

    let waiting = tokio::spawn({
        let app = Arc::clone(&app);
        let recipient = Arc::clone(&recipient);
        async move {
            app.fetch(&recipient.grant_token, &format!("wait=20&after={cursor}"))
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !waiting.is_finished(),
        "the pending ping is behind the cursor"
    );
    let other_sender = TestSender::new();
    send_ok(&app, &other_sender, &ping(&recipient, "s1", "new")).await;

    let response = tokio::time::timeout(WELL_BEFORE_THE_WAIT_ENDS, waiting)
        .await
        .expect("the notification of the newer ping wakes the fetch")
        .unwrap();
    assert_eq!(response.body["pings"][0]["payload"], "new");
    assert_eq!(response.body["pings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[pubky_test_utils::test]
async fn a_fetch_reads_the_one_inbox_it_names() {
    let app = TestApp::new().await;
    let (sender, recipient) = sender_and_recipient(&app).await;
    app.create_inbox(&recipient, &inbox_path("s2")).await;
    send_ok(&app, &sender, &ping(&recipient, "s1", "x")).await;
    send_ok(&app, &sender, &ping(&recipient, "s2", "x")).await;

    let one_inbox = app
        .fetch_path(&recipient.grant_token, &inbox_path("s2"), "")
        .await;
    assert_eq!(paths_of(&one_inbox.body), [inbox_path("s2")]);

    let without_an_inbox = app
        .request(
            Method::GET,
            "/inbox/pings",
            Some(&recipient.grant_token),
            None,
        )
        .await;
    assert_eq!(without_an_inbox.status, StatusCode::BAD_REQUEST);
    assert_eq!(without_an_inbox.error_code(), "invalid_request");

    let not_an_inbox = app
        .fetch_path(&recipient.grant_token, "/pub/test.app/s2/", "")
        .await;
    assert_eq!(not_an_inbox.error_code(), "invalid_path");
}
