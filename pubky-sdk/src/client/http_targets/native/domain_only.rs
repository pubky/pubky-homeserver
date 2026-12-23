//! Exercise a tunnel-only homeserver through the native SDK and a local HTTPS proxy.

use super::ResolvedTransport;
use crate::{ClientId, Keypair, Pubky, PubkyHttpClient};
use pubky_testnet::{Testnet, pubky_homeserver::ConfigToml};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const DOMAIN: &str = "hs.example.test";
const CERT: &[u8] = include_bytes!("../../test_certs/tunnel.pem");

fn start_https_proxy(listener: TcpListener, upstream: SocketAddr) {
    let cert = CertificateDer::from_pem_slice(CERT).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("../../test_certs/server.key")).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = acceptor.accept(stream).await.unwrap();
                let mut http = TcpStream::connect(upstream).await.unwrap();
                let _ = copy_bidirectional(&mut tls, &mut http).await;
            });
        }
    });
}

fn tunnel_sdk(testnet: &Testnet) -> Pubky {
    let mut client = PubkyHttpClient::builder()
        // Bound the TLS handshake if a regression selects the unrelated socket.
        .request_timeout(Duration::from_secs(10))
        .pkarr(|builder| {
            *builder = testnet.pkarr_client_builder();
            builder
        })
        .build()
        .unwrap();
    // Override only the IP. The SDK must get the proxy port from the signed packet.
    client.icann_http = reqwest::Client::builder()
        .no_proxy()
        .resolve(DOMAIN, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .add_root_certificate(reqwest::Certificate::from_pem(CERT).unwrap())
        .build()
        .unwrap();

    Pubky::with_client(client)
}

#[tokio::test]
#[pubky_testnet::test]
async fn domain_only_signup_signin_and_storage_skip_direct_probe() {
    // An unrelated process accepting TCP on the advertised port used to
    // convince the SDK to select Pubky TLS on the client's own machine.
    let unrelated = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    unrelated.set_nonblocking(true).unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();

    let mut config = ConfigToml::default_test_config();
    config.pkdns.publish_pubky_tls = false;
    config.pkdns.public_pubky_tls_port = Some(unrelated.local_addr().unwrap().port());
    config.pkdns.icann_domain = Some(DOMAIN.parse().unwrap());
    config.pkdns.public_icann_http_port = Some(proxy_port);

    let mut testnet = Testnet::new().await.unwrap();
    let server = testnet
        .create_homeserver_with(config, Keypair::random())
        .await
        .unwrap();
    let homeserver = server.public_key();
    let upstream = server.icann_http_url().socket_addrs(|| None).unwrap()[0];
    start_https_proxy(proxy, upstream);

    let sdk = tunnel_sdk(&testnet);
    let signer = sdk.signer(Keypair::random());
    signer.signup(&homeserver, None).await.unwrap();
    let session = signer
        .signin_blocking(ClientId::new("tunnel.test").unwrap())
        .await
        .unwrap();

    let path = "/pub/tunnel.test/message";
    session.storage().put(path, "hello").await.unwrap();
    let owner = signer.public_key();
    let response = sdk
        .public_storage()
        .get(format!("{owner}{path}"))
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "hello");

    for name in [homeserver.z32(), format!("_pubky.{}", owner.z32())] {
        let Some(ResolvedTransport::Icann { domain, port }) = sdk.client().transport.cached(&name)
        else {
            panic!("expected {name} to resolve through the tunnel");
        };
        assert_eq!(domain, DOMAIN);
        assert_eq!(port, Some(proxy_port));
    }
    assert_eq!(
        unrelated.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}
