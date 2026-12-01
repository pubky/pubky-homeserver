//! The inbox across homeservers: a user of one homeserver sends a ping to a
//! user of another, who receives and acknowledges it with their own session.

use std::time::Duration;

use pubky_testnet::pubky::errors::{Error, RequestError};
use pubky_testnet::pubky::{
    ClientId, FetchOptions, InboxSender, Keypair, OutgoingPing, PubkySession, StatusCode,
};
use pubky_testnet::pubky_common::crypto::PublicKey;
use pubky_testnet::EphemeralTestnet;

/// Signs a new user up at `homeserver` and signs them in with a grant session.
async fn sign_up(testnet: &EphemeralTestnet, homeserver: &PublicKey) -> PubkySession {
    let signer = testnet.sdk().unwrap().signer(Keypair::random());
    signer.signup(homeserver, None).await.unwrap();
    signer
        .signin(ClientId::new("inbox.e2e").unwrap())
        .await
        .unwrap()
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

    // The sender finds the recipient's homeserver and signs in there.
    let resolved = testnet
        .sdk()
        .unwrap()
        .pkdns()
        .get_homeserver_of(&recipient.public_key())
        .await
        .unwrap()
        .expect("the recipient published their homeserver");
    assert_eq!(resolved, recipient_homeserver);
    let inbox_sender = InboxSender::sign_in(&sender, &resolved).await.unwrap();

    // The recipient waits for a ping while the sender sends one.
    let waiting = tokio::spawn({
        let inbox = recipient.inbox();
        async move {
            inbox
                .fetch(FetchOptions {
                    wait: Some(Duration::from_secs(10)),
                    ..FetchOptions::default()
                })
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let accepted = inbox_sender
        .send(&OutgoingPing {
            recipient: recipient.public_key(),
            slot: "chat".into(),
            payload: "ciphertext".into(),
            ttl: None,
        })
        .await
        .unwrap();
    assert!(!accepted.expires_at.is_empty());

    let pings = waiting.await.unwrap().unwrap();
    assert_eq!(pings.len(), 1);
    assert_eq!(pings[0].sender, sender.public_key().z32());
    assert_eq!(pings[0].payload, "ciphertext");

    recipient.inbox().acknowledge(&pings).await.unwrap();
    let remaining = recipient
        .inbox()
        .fetch(FetchOptions::default())
        .await
        .unwrap();
    assert!(remaining.is_empty());

    inbox_sender.sign_out().await.unwrap();
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_homeserver_only_accepts_pings_for_its_own_users() {
    let mut testnet = EphemeralTestnet::builder().build().await.unwrap();
    let first_homeserver = testnet.homeserver_app().public_key();
    let second_homeserver = testnet
        .create_random_homeserver()
        .await
        .unwrap()
        .public_key();
    let sender = sign_up(&testnet, &first_homeserver).await;
    let recipient = sign_up(&testnet, &second_homeserver).await;

    // The sender signs in at its own homeserver, which doesn't host the recipient.
    let wrong_homeserver = InboxSender::sign_in(&sender, &first_homeserver)
        .await
        .unwrap();
    let error = wrong_homeserver
        .send(&OutgoingPing {
            recipient: recipient.public_key(),
            slot: "chat".into(),
            payload: "x".into(),
            ttl: None,
        })
        .await
        .unwrap_err();

    let Error::Request(RequestError::Server {
        status, message, ..
    }) = error
    else {
        panic!("expected a server error, got {error}");
    };
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(message.contains("inbox_not_found"), "{message}");
}
