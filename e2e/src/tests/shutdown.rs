//! Graceful shutdown of the whole homeserver app.

use std::time::Duration;

use futures::StreamExt;
use pubky_testnet::pubky::{Keypair, Method, StatusCode};
use pubky_testnet::pubky_homeserver::{AppContext, ConfigToml, HomeserverApp};
use pubky_testnet::EphemeralTestnet;
use tokio::time::timeout;

/// Start a homeserver in `testnet` that the test owns, because shutting a
/// homeserver down consumes it.
async fn start_owned_homeserver(testnet: &EphemeralTestnet) -> HomeserverApp {
    let mut config = ConfigToml::default_test_config();
    config.pkdns.dht_bootstrap_nodes = Some(testnet.testnet.dht_bootstrap_nodes());
    let context = AppContext::new_ephemeral(config, Keypair::random(), None)
        .await
        .unwrap();
    HomeserverApp::start(context).await.unwrap()
}

/// A live event stream never finishes on its own. Shutdown ends it, rather
/// than waiting out the grace period and cutting it off.
#[tokio::test]
#[pubky_testnet::test]
async fn shutdown_ends_live_event_streams_without_waiting_for_them() {
    let testnet = EphemeralTestnet::start_minimal().await.unwrap();
    let server = start_owned_homeserver(&testnet).await;
    let pubky = testnet.sdk().unwrap();
    let signer = pubky.signer(Keypair::random());
    signer.signup(&server.public_key(), None).await.unwrap();

    let stream_url = format!(
        "https://{}/events-stream?user={}&live=true",
        server.public_key().z32(),
        signer.public_key().z32()
    );
    let response = pubky
        .client()
        .request(Method::GET, &stream_url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.bytes_stream();

    // A stream left open would hold shutdown for the whole grace period.
    let well_below_grace_period = HomeserverApp::SHUTDOWN_GRACE_PERIOD / 2;
    timeout(well_below_grace_period, server.shutdown())
        .await
        .expect("shutdown should not wait for a live stream");

    let stream_end = timeout(Duration::from_secs(5), async {
        while let Some(chunk) = stream.next().await {
            chunk?;
        }
        Ok::<_, reqwest::Error>(())
    })
    .await
    .expect("the stream should end");
    stream_end.expect("the stream should end cleanly, not be cut off");
}
