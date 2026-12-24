use pubky_testnet::{
    pubky::{
        errors::RequestError, BatchReadItem, Error, FeatureSupport, Keypair, Method, PublicKey,
        StatusCode,
    },
    pubky_common::crypto::hash,
    pubky_homeserver::{ConfigToml, GlobPattern, HttpMethod, LimitKeyType, PathLimit},
    EphemeralTestnet,
};

use super::build_full_testnet;
use crate::tests::signup_and_signin;

async fn testnet_with(config: ConfigToml) -> EphemeralTestnet {
    EphemeralTestnet::builder()
        .config(config)
        .build()
        .await
        .unwrap()
}

fn found(content: &[u8], content_type: &str) -> BatchReadItem {
    BatchReadItem::Found {
        content_hash: hash(content),
        content_type: content_type.to_string(),
        content: content.to_vec(),
    }
}

#[tokio::test]
#[pubky_testnet::test]
async fn each_address_gets_its_own_item_in_the_order_asked() {
    let testnet = build_full_testnet().await;
    let homeserver = testnet.homeserver_app().public_key();
    let pubky = testnet.sdk().unwrap();
    let alice = signup_and_signin(&pubky.signer(Keypair::random()), &homeserver).await;
    let bob = signup_and_signin(&pubky.signer(Keypair::random()), &homeserver).await;
    let large = vec![7u8; 5000];
    alice
        .storage()
        .put("/pub/app/a.txt", "alice")
        .await
        .unwrap();
    alice
        .storage()
        .put("/pub/app/large.bin", large.clone())
        .await
        .unwrap();
    alice
        .storage()
        .put("/priv/app/secret.txt", "secret")
        .await
        .unwrap();
    bob.storage()
        .put("/pub/app/My File.json", "{}")
        .await
        .unwrap();
    let (alice, bob) = (alice.public_key(), bob.public_key());

    let items = pubky
        .public_storage()
        .get_many_from(
            &homeserver,
            [
                (&bob, "/pub/app/My File.json"),
                (&alice, "/pub/app/missing.txt"),
                (&alice, "/pub/app/large.bin"),
                (&alice, "/priv/app/secret.txt"),
                (&alice, "/pub/app/a.txt"),
                (&bob, "/pub/app/My File.json"),
            ],
        )
        .await
        .unwrap();

    let bobs_file = found(b"{}", "application/json");
    assert_eq!(
        items,
        vec![
            bobs_file.clone(),
            BatchReadItem::NotFound,
            BatchReadItem::TooLarge {
                content_hash: Some(hash(&large)),
                size: 5000,
            },
            BatchReadItem::Forbidden,
            found(b"alice", "text/plain"),
            bobs_file,
        ]
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn files_past_the_homeserver_item_limit_are_deferred() {
    let mut config = ConfigToml::default_test_config();
    config.drive.batch_read.max_items = 1;
    let testnet = testnet_with(config).await;
    let homeserver = testnet.homeserver_app().public_key();
    let pubky = testnet.sdk().unwrap();
    let session = signup_and_signin(&pubky.signer(Keypair::random()), &homeserver).await;
    session.storage().put("/pub/a.txt", "a").await.unwrap();
    session.storage().put("/pub/b.txt", "b").await.unwrap();
    let user = session.public_key();

    let items = pubky
        .public_storage()
        .get_many_from(&homeserver, [(&user, "/pub/a.txt"), (&user, "/pub/b.txt")])
        .await
        .unwrap();

    assert_eq!(
        items,
        vec![found(b"a", "text/plain"), BatchReadItem::Deferred]
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn no_addresses_sends_no_request() {
    let pubky = build_full_testnet().await.sdk().unwrap();
    // No homeserver has this key, so a request to it would fail.
    let nowhere = Keypair::random().public_key();

    let items = pubky
        .public_storage()
        .get_many_from(&nowhere, Vec::<(PublicKey, &str)>::new())
        .await
        .unwrap();

    assert!(items.is_empty());
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_rate_limited_request_fails_with_the_wait() {
    let mut config = ConfigToml::default_test_config();
    config.drive.rate_limits = vec![PathLimit {
        path: GlobPattern::new("/storage"),
        method: HttpMethod(Method::from_bytes(b"QUERY").unwrap()),
        quota: "1r/m".parse().unwrap(),
        key: LimitKeyType::Ip,
        burst: None,
        whitelist: Vec::new(),
    }];
    let testnet = testnet_with(config).await;
    let homeserver = testnet.homeserver_app().public_key();
    let public = testnet.sdk().unwrap().public_storage();
    let user = Keypair::random().public_key();
    let addresses = [(&user, "/pub/a.txt")];
    public.get_many_from(&homeserver, addresses).await.unwrap();

    let error = public
        .get_many_from(&homeserver, addresses)
        .await
        .unwrap_err();

    let Error::Request(error) = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        matches!(error, RequestError::Server { status, .. } if status == StatusCode::TOO_MANY_REQUESTS),
        "{error:?}"
    );
    assert!(
        error
            .retry_after()
            .is_some_and(|wait| (1..=60).contains(&wait.as_secs())),
        "{error:?}"
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_request_the_homeserver_refuses_fails_with_its_status() {
    let mut config = ConfigToml::default_test_config();
    config.drive.batch_read.max_items = 1;
    let testnet = testnet_with(config).await;
    let homeserver = testnet.homeserver_app().public_key();
    let public = testnet.sdk().unwrap().public_storage();
    let user = Keypair::random().public_key();
    // The homeserver reads a request as long as its item limit allows, here one line.
    let too_many: Vec<_> = (0..50)
        .map(|index| (&user, format!("/pub/file-{index}.txt")))
        .collect();

    for (addresses, expected) in [
        (too_many, StatusCode::PAYLOAD_TOO_LARGE),
        // A path the SDK accepts and the homeserver does not.
        (
            vec![(&user, r"/pub/back\slash.txt".to_string())],
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let error = public
            .get_many_from(&homeserver, addresses)
            .await
            .unwrap_err();

        assert!(
            matches!(error, Error::Request(RequestError::Server { status, .. }) if status == expected),
            "expected {expected}: {error:?}"
        );
    }
}

#[tokio::test]
#[pubky_testnet::test]
async fn a_homeserver_that_cannot_be_reached_fails_the_call() {
    let pubky = build_full_testnet().await.sdk().unwrap();
    let nowhere = Keypair::random().public_key();
    let user = Keypair::random().public_key();

    let error = pubky
        .public_storage()
        .get_many_from(&nowhere, [(&user, "/pub/a.txt")])
        .await
        .unwrap_err();

    assert!(
        matches!(error, Error::Request(RequestError::Transport(_))),
        "{error:?}"
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn support_is_reported_per_homeserver() {
    let testnet = build_full_testnet().await;
    let public = testnet.sdk().unwrap().public_storage();

    assert_eq!(
        public
            .batch_read_support(&testnet.homeserver_app().public_key())
            .await,
        FeatureSupport::Supported
    );
    assert_eq!(
        public
            .batch_read_support(&Keypair::random().public_key())
            .await,
        FeatureSupport::Unknown
    );
}
