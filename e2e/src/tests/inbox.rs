//! The inbox across homeservers: a user of one homeserver sends a ping to a
//! user of another, who receives and acknowledges it with their own session.

use std::time::{Duration, Instant};

use pubky_testnet::pubky::errors::{AuthError, Error, RequestError};
use pubky_testnet::pubky::{
    ClientId, InboxFetchOptions, Keypair, OutgoingPing, PingAcknowledgment, Pubky, PubkyHttpClient,
    PubkySession, ReceivedPing, StatusCode, MAX_INBOX_FETCH_WAIT,
};
use pubky_testnet::pubky_common::crypto::PublicKey;
use pubky_testnet::EphemeralTestnet;

use crate::tests::legacy_cookie_session;

/// The inbox every test user creates.
const CHAT_INBOX: &str = "/pub/inbox.e2e/chat/";

/// Signs a new user up at `homeserver`, signs them in with a root grant
/// session, and creates their [`CHAT_INBOX`].
async fn sign_up(testnet: &EphemeralTestnet, homeserver: &PublicKey) -> PubkySession {
    let signer = testnet.sdk().unwrap().signer(Keypair::random());
    signer.signup(homeserver, None).await.unwrap();
    let session = signer
        .signin(ClientId::new("inbox.e2e").unwrap())
        .await
        .unwrap();
    session.inbox().create(CHAT_INBOX).await.unwrap();
    session
}

/// The session of `session`'s user on `client`, so that a test can make single
/// requests with that client's timeouts. Signing up with short timeouts would
/// fail when many tests run at once.
async fn session_on(client: PubkyHttpClient, session: &PubkySession) -> PubkySession {
    let secret = session
        .as_grant()
        .unwrap()
        .export_local_secret()
        .await
        .unwrap();
    Pubky::with_client(client)
        .restore_session(&secret)
        .await
        .unwrap()
}

/// Options of a fetch that waits `wait` for a ping.
fn waiting(wait: Duration) -> InboxFetchOptions {
    InboxFetchOptions {
        wait: Some(wait),
        ..InboxFetchOptions::default()
    }
}

fn chat_ping(recipient: &PubkySession, payload: &str) -> OutgoingPing {
    OutgoingPing {
        recipient: recipient.public_key(),
        inbox: CHAT_INBOX.into(),
        payload: Some(payload.into()),
        ttl: None,
    }
}

/// The status and code of a homeserver's rejection.
fn server_error(error: Error) -> (StatusCode, Option<String>) {
    let Error::Request(error @ RequestError::Server { status, .. }) = &error else {
        panic!("expected a server error, got {error}");
    };
    (*status, error.error_code())
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_user_of_one_homeserver_pings_a_user_of_another() {
    let mut testnet = EphemeralTestnet::builder().build().await.unwrap();
    let sender_homeserver = testnet.homeserver_app().public_key();
    let recipient_homeserver = testnet
        .create_random_homeserver()
        .await
        .unwrap()
        .public_key();
    let sender = sign_up(&testnet, &sender_homeserver).await;
    let recipient = sign_up(&testnet, &recipient_homeserver).await;

    // The recipient waits for a ping while the sender sends one.
    let waiting = tokio::spawn({
        let inbox = recipient.inbox();
        async move {
            inbox
                .fetch(
                    CHAT_INBOX,
                    InboxFetchOptions {
                        wait: Some(Duration::from_secs(10)),
                        ..InboxFetchOptions::default()
                    },
                )
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // One call resolves the recipient's homeserver and sends the signed ping.
    let accepted = sender
        .inbox()
        .send(&chat_ping(&recipient, "ciphertext"))
        .await
        .unwrap();
    assert!(!accepted.expires_at.is_empty());

    let pings = waiting.await.unwrap().unwrap();
    assert_eq!(pings.len(), 1);
    assert_eq!(pings[0].sender, sender.public_key());
    assert_eq!(pings[0].inbox, CHAT_INBOX);
    assert_eq!(pings[0].payload.as_deref(), Some("ciphertext"));

    recipient.inbox().acknowledge(&pings).await.unwrap();
    let remaining = recipient
        .inbox()
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert!(remaining.is_empty());
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_user_pings_their_own_inbox() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let user = sign_up(&testnet, &homeserver).await;

    user.inbox()
        .send(&chat_ping(&user, "note to self"))
        .await
        .unwrap();

    let pings = user
        .inbox()
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert_eq!(pings.len(), 1);
    assert_eq!(pings[0].sender, user.public_key());
    assert_eq!(pings[0].payload.as_deref(), Some("note to self"));

    user.inbox().acknowledge(&pings).await.unwrap();
    let remaining = user
        .inbox()
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert!(remaining.is_empty());
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_ping_is_acknowledged_by_its_sender_inbox_and_revision_alone() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let sender = sign_up(&testnet, &homeserver).await;
    let recipient = sign_up(&testnet, &homeserver).await;
    sender
        .inbox()
        .send(&chat_ping(&recipient, "x"))
        .await
        .unwrap();
    let inbox = recipient.inbox();
    let pings = inbox
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    let kept = PingAcknowledgment {
        sender: sender.public_key(),
        inbox: CHAT_INBOX.into(),
        revision: pings[0].revision.clone(),
    };

    // Spawned, so that the test also fails to compile if the future of
    // `acknowledge` stops being `Send`.
    tokio::spawn({
        let inbox = inbox.clone();
        async move { inbox.acknowledge([kept]).await }
    })
    .await
    .unwrap()
    .unwrap();

    let remaining = inbox
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert!(remaining.is_empty());
}

#[tokio::test]
#[pubky_testnet::test]
async fn deleting_an_inbox_deletes_its_pings_and_rejects_new_ones() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let sender = sign_up(&testnet, &homeserver).await;
    let recipient = sign_up(&testnet, &homeserver).await;
    sender
        .inbox()
        .send(&chat_ping(&recipient, "x"))
        .await
        .unwrap();

    recipient.inbox().delete(CHAT_INBOX).await.unwrap();

    let pings = recipient
        .inbox()
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert!(pings.is_empty());
    let error = sender
        .inbox()
        .send(&chat_ping(&recipient, "y"))
        .await
        .unwrap_err();
    let (status, code) = server_error(error);
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(code.as_deref(), Some("inbox_not_found"));
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_recipient_reads_each_inbox_on_its_own_and_past_unacknowledged_pings() {
    const NEWS_INBOX: &str = "/pub/inbox.e2e/news/";
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let sender = sign_up(&testnet, &homeserver).await;
    let recipient = sign_up(&testnet, &homeserver).await;
    let inbox = recipient.inbox();
    inbox.create(NEWS_INBOX).await.unwrap();
    sender
        .inbox()
        .send(&chat_ping(&recipient, "first in chat"))
        .await
        .unwrap();
    sender
        .inbox()
        .send(&OutgoingPing {
            inbox: NEWS_INBOX.into(),
            ..chat_ping(&recipient, "news")
        })
        .await
        .unwrap();
    // A second sender, so that the chat inbox holds two pings.
    inbox
        .send(&chat_ping(&recipient, "second in chat"))
        .await
        .unwrap();
    let payloads = |pings: &[ReceivedPing]| -> Vec<Option<String>> {
        pings.iter().map(|ping| ping.payload.clone()).collect()
    };

    let news = inbox
        .fetch(NEWS_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert_eq!(payloads(&news), [Some("news".to_owned())]);
    assert_eq!(news[0].inbox, NEWS_INBOX);

    let oldest_in_chat = inbox
        .fetch(
            CHAT_INBOX,
            InboxFetchOptions {
                limit: Some(1),
                ..InboxFetchOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        payloads(&oldest_in_chat),
        [Some("first in chat".to_owned())]
    );
    // Nothing was acknowledged, and the cursor still moves on.
    let after_oldest = inbox
        .fetch(
            CHAT_INBOX,
            InboxFetchOptions {
                after: Some(oldest_in_chat[0].cursor.clone()),
                ..InboxFetchOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(payloads(&after_oldest), [Some("second in chat".to_owned())]);
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_session_without_a_grant_is_told_so_before_any_request() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let recipient = sign_up(&testnet, &homeserver).await;
    let pubky = testnet.sdk().unwrap();
    let signer = pubky.signer(Keypair::random());
    signer.signup(&homeserver, None).await.unwrap();
    let inbox = legacy_cookie_session(&pubky, &signer).await.inbox();

    let errors = [
        inbox.send(&chat_ping(&recipient, "x")).await.unwrap_err(),
        inbox
            .fetch(CHAT_INBOX, InboxFetchOptions::default())
            .await
            .unwrap_err(),
        inbox
            .acknowledge(Vec::<PingAcknowledgment>::new())
            .await
            .unwrap_err(),
    ];

    for error in errors {
        assert!(
            matches!(error, Error::Authentication(AuthError::Validation(_))),
            "{error}"
        );
    }
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_fetch_that_asks_to_wait_longer_than_the_maximum_is_rejected() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let recipient = sign_up(&testnet, &homeserver).await;

    let error = recipient
        .inbox()
        .fetch(
            CHAT_INBOX,
            InboxFetchOptions {
                wait: Some(MAX_INBOX_FETCH_WAIT + Duration::from_millis(1)),
                ..InboxFetchOptions::default()
            },
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, Error::Request(RequestError::Validation { .. })),
        "{error}"
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_waiting_fetch_outlasts_a_shorter_request_timeout_of_its_client() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let wait = Duration::from_secs(3);
    let client = testnet
        .client_builder()
        .request_timeout(wait - Duration::from_secs(1))
        .build()
        .unwrap();
    let recipient = session_on(client, &sign_up(&testnet, &homeserver).await).await;

    let started = Instant::now();
    let pings = recipient
        .inbox()
        .fetch(CHAT_INBOX, waiting(wait))
        .await
        .unwrap();

    assert!(pings.is_empty());
    assert!(started.elapsed() >= wait, "the fetch waited");
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_fetch_that_waits_longer_than_the_clients_read_timeout_allows_is_rejected() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let wait = Duration::from_secs(3);
    // The read timeout also runs while the homeserver waits, and would end
    // this fetch after 2 seconds with a transport timeout.
    let client = testnet
        .client_builder()
        .read_timeout(wait - Duration::from_secs(1))
        .build()
        .unwrap();
    let recipient = session_on(client, &sign_up(&testnet, &homeserver).await).await;

    let error = recipient
        .inbox()
        .fetch(CHAT_INBOX, waiting(wait))
        .await
        .unwrap_err();

    assert!(
        matches!(error, Error::Request(RequestError::Validation { .. })),
        "{error}"
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_fetch_waits_under_a_read_timeout_of_the_client_that_allows_it() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let wait = Duration::from_secs(3);
    let client = testnet
        .client_builder()
        .read_timeout(wait + Duration::from_secs(10))
        .build()
        .unwrap();
    let recipient = session_on(client, &sign_up(&testnet, &homeserver).await).await;

    let started = Instant::now();
    let pings = recipient
        .inbox()
        .fetch(CHAT_INBOX, waiting(wait))
        .await
        .unwrap();

    assert!(pings.is_empty());
    assert!(started.elapsed() >= wait, "the fetch waited");
}

#[tokio::test]
#[pubky_testnet::test]
async fn more_pings_than_one_request_takes_are_acknowledged_in_several() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let sender = sign_up(&testnet, &homeserver).await;
    let recipient = sign_up(&testnet, &homeserver).await;
    sender
        .inbox()
        .send(&chat_ping(&recipient, "x"))
        .await
        .unwrap();
    let inbox = recipient.inbox();
    let pending = inbox
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    // 100 pings fill a request. The homeserver ignores these, because their
    // revision isn't pending, and the pending ping needs a second request.
    let not_pending = ReceivedPing {
        revision: "00000000-0000-4000-8000-000000000000".into(),
        ..pending[0].clone()
    };
    let mut pings = vec![not_pending; 100];
    pings.extend(pending);

    inbox.acknowledge(&pings).await.unwrap();

    let remaining = inbox
        .fetch(CHAT_INBOX, InboxFetchOptions::default())
        .await
        .unwrap();
    assert!(remaining.is_empty());
}

#[tokio::test]
#[pubky_testnet::test]
async fn an_inbox_that_could_never_receive_is_not_created() {
    let testnet = EphemeralTestnet::builder().build().await.unwrap();
    let homeserver = testnet.homeserver_app().public_key();
    let recipient = sign_up(&testnet, &homeserver).await;
    // The path of this inbox's `.inbox` file is one byte over the 255 a
    // homeserver delivers pings to.
    let too_long = format!("/pub/{}/", "k".repeat(244));

    let error = recipient.inbox().create(&too_long).await.unwrap_err();

    assert!(
        matches!(error, Error::Request(RequestError::Validation { .. })),
        "{error}"
    );
}
