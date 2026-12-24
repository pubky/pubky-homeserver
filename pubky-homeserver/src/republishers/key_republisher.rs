//! Background task to republish the homeserver's pkarr packet to the DHT.
//!
//! This task is started by the [crate::HomeserverCore] and runs until the homeserver is stopped.
//!
//! The task is responsible for:
//! - Republishing the homeserver's pkarr packet to the DHT every hour.
//! - Stopping the task when the homeserver is stopped.

use std::borrow::Cow;
use std::net::IpAddr;

use anyhow::Result;
use pkarr::dns::Name;
use pkarr::errors::PublishError;
use pkarr::{
    dns::rdata::{SVCParam, SVCB},
    SignedPacket,
};

use crate::app_context::AppContext;
use crate::data_directory::PkdnsToml;
use pubky_common::crypto::Keypair;
use tokio::task::JoinHandle;
use tokio::time::{interval, Duration};

/// Errors that can occur when building a `Republishers`.
#[derive(Debug, thiserror::Error)]
pub enum KeyRepublisherBuildError {
    /// Failed to run the key republisher.
    #[error("Key republisher error: {0}")]
    KeyRepublisher(anyhow::Error),
}

/// Republishes the homeserver's pkarr packet to the DHT every hour.
pub(crate) struct HomeserverKeyRepublisher {
    join_handle: JoinHandle<()>,
}

impl HomeserverKeyRepublisher {
    pub async fn start(
        context: &AppContext,
        icann_http_port: u16,
        pubky_tls_port: u16,
    ) -> Result<Self> {
        let signed_packet = create_signed_packet(
            &context.config_toml.pkdns,
            &context.keypair,
            icann_http_port,
            pubky_tls_port,
        )?;
        let join_handle =
            Self::start_periodic_republish(context.pkarr_client.clone(), &signed_packet).await?;
        Ok(Self { join_handle })
    }

    async fn publish_once(
        client: &pkarr::Client,
        signed_packet: &SignedPacket,
    ) -> Result<(), PublishError> {
        let res = client.publish(signed_packet).await;
        if let Err(e) = &res {
            tracing::warn!("Failed to publish the homeserver's pkarr packet to the DHT: {e}",);
        } else {
            tracing::info!("Published the homeserver's pkarr packet to the DHT.");
        }
        res.map(|_| ())
    }

    /// Start the periodic republish task which will republish the server packet to the DHT every hour.
    ///
    /// # Errors
    /// - Throws an error if the initial publish fails.
    /// - Throws an error if the periodic republish task is already running.
    async fn start_periodic_republish(
        client: pkarr::Client,
        signed_packet: &SignedPacket,
    ) -> anyhow::Result<JoinHandle<()>> {
        // Publish once to make sure the packet is published to the DHT before this
        // function returns.
        // Throws an error if the packet is not published to the DHT.
        Self::publish_once(&client, signed_packet).await?;

        // Start the periodic republish task.
        let signed_packet = signed_packet.clone();
        let handle = tokio::spawn(async move {
            let mut interval = interval(Duration::from_hours(1));
            interval.tick().await; // This ticks immediatly. Wait for first interval before starting the loop.
            loop {
                interval.tick().await;
                let _ = Self::publish_once(&client, &signed_packet).await;
            }
        });

        Ok(handle)
    }

    /// Stop the periodic republish task.
    pub fn stop(&self) {
        self.join_handle.abort();
    }
}

impl Drop for HomeserverKeyRepublisher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn create_signed_packet(
    pkdns: &PkdnsToml,
    keypair: &Keypair,
    local_icann_http_port: u16,
    local_pubky_tls_port: u16,
) -> Result<SignedPacket> {
    let root_name: Name = "."
        .try_into()
        .expect(". is the root domain and always valid");

    let mut signed_packet_builder = SignedPacket::builder();

    let public_ip = pkdns.public_ip;
    let public_pubky_tls_port = pkdns.advertised_pubky_tls_port(local_pubky_tls_port);
    if let Some(port) = public_pubky_tls_port {
        let mut svcb = SVCB::new(1, root_name.clone());
        svcb.set_port(port);
        match public_ip {
            IpAddr::V4(ip) => svcb.set_ipv4hint(&[ip.to_bits()]),
            IpAddr::V6(ip) => svcb.set_ipv6hint(&[ip.to_bits()]),
        }
        signed_packet_builder = signed_packet_builder.https(root_name.clone(), svcb, 60 * 60);
    }

    // Browsers use the domain. Native clients prefer the direct route when available.
    if let Some(domain) = &pkdns.icann_domain {
        let mut svcb = SVCB::new(10, root_name.clone());
        let public_icann_http_port = pkdns.icann_port(local_icann_http_port);
        let http_port_be_bytes = public_icann_http_port.to_be_bytes();
        if domain.0 == "localhost" {
            svcb.set_param(SVCParam::Unknown(
                pubky_common::constants::reserved_param_keys::HTTP_PORT,
                Cow::Borrowed(&http_port_be_bytes),
            ));
        } else if public_pubky_tls_port.is_none() && public_icann_http_port != 443 {
            svcb.set_port(public_icann_http_port);
        }
        svcb.target = domain.0.as_str().try_into()?;
        signed_packet_builder = signed_packet_builder.https(root_name.clone(), svcb, 60 * 60);
    }

    if public_pubky_tls_port.is_some() {
        signed_packet_builder = signed_packet_builder.address(root_name, public_ip, 60 * 60);
    }

    Ok(signed_packet_builder.build(keypair)?)
}

#[cfg(test)]
mod tests {
    use futures_lite::StreamExt;
    use pkarr::dns::rdata::{RData, A, AAAA, HTTPS};
    use pkarr::{extra::endpoints::Endpoint, ResolvePolicy};
    use pubky_common::constants::reserved_param_keys::HTTP_PORT;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    use super::*;
    use crate::republishers::pkarr_republisher::test_client_builder;

    async fn test_context() -> (AppContext, mainline::Testnet) {
        let dht = mainline::Testnet::builder(1).build().unwrap();
        let pkarr_builder = test_client_builder(&dht);
        let context = Arc::try_unwrap(AppContext::test().await)
            .ok()
            .expect("unique Arc")
            .with_pkarr(pkarr_builder.clone().build().unwrap(), pkarr_builder);
        (context, dht)
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_resolve_https_endpoint_with_pkarr_client() {
        let (context, _dht) = test_context().await;
        let _republisher = HomeserverKeyRepublisher::start(&context, 8080, 8080)
            .await
            .unwrap();
        let pkarr_client = context.pkarr_client.clone();
        let hs_pubky = context.keypair.public_key();
        // Make sure the pkarr packet of the hs is resolvable.
        let _packet = pkarr_client
            .resolve(&hs_pubky, ResolvePolicy::CacheFirst)
            .await
            .unwrap();
        // Make sure the pkarr client can resolve the endpoint of the hs.
        let qname = hs_pubky.z32();
        let endpoint = pkarr_client
            .resolve_https_endpoint(qname.as_str())
            .await
            .unwrap();
        assert_eq!(
            endpoint.to_socket_addrs().first().unwrap().clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080)
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_endpoints() {
        let (context, _dht) = test_context().await;
        let context = context.with_keypair(pubky_common::crypto::Keypair::random());
        let _republisher = HomeserverKeyRepublisher::start(&context, 8080, 8080)
            .await
            .unwrap();
        let pubkey = context.keypair.public_key();

        let client = context.pkarr_builder.clone().build().unwrap();
        let packet = client
            .resolve(&pubkey, ResolvePolicy::CacheFirst)
            .await
            .unwrap();
        let rr: Vec<&pkarr::dns::ResourceRecord> = packet.all_resource_records().collect();
        assert_eq!(rr.len(), 3);

        let endpoints: Vec<Endpoint> = client
            .resolve_https_endpoints(&pubkey.to_z32())
            .collect()
            .await;
        assert_eq!(endpoints.len(), 2);

        //SignedPacket
        //{
        // ResourceRecord {
        // name: Name("8um71us3fyw6h8wbcxb5ar3rwusy1a6u49956ikzojg3gcwd1dty", "54"),
        // class: IN,
        // ttl: 3600,
        // rdata: A(A { address: 574725291 }),
        // cache_flush: false },
        //
        // ResourceRecord {
        // name: Name("8um71us3fyw6h8wbcxb5ar3rwusy1a6u49956ikzojg3gcwd1dty", "54"),
        // class: IN,
        // ttl: 3600,
        // rdata: HTTPS(HTTPS(SVCB {
        // priority: 0,
        // target: Name("", "1"),
        // params: {3: [24, 143]} })),
        // cache_flush: false },
        //
        // ResourceRecord {
        // name: Name("8um71us3fyw6h8wbcxb5ar3rwusy1a6u49956ikzojg3gcwd1dty", "54"),
        // class: IN,
        // ttl: 3600,
        // rdata: HTTPS(HTTPS(SVCB {
        // priority: 10,
        // target: Name("homeserver.pubky.app", "22"), params: {} })),
        // cache_flush: false }],
        //
        //[
        // Endpoint {
        // target: ".",
        // public_key: PublicKey(8um71us3fyw6h8wbcxb5ar3rwusy1a6u49956ikzojg3gcwd1dty),
        // port: 6287,
        // addrs: [34.65.156.171],
        // params: {3: [24, 143]} },
        //
        // Endpoint {
        // target: "homeserver.pubky.app",
        // public_key: PublicKey(8um71us3fyw6h8wbcxb5ar3rwusy1a6u49956ikzojg3gcwd1dty),
        // port: 0,
        // addrs: [],
        // params: {} }]
    }

    fn apex_records(packet: &SignedPacket) -> Vec<RData<'_>> {
        packet
            .resource_records(".")
            .map(|record| record.rdata.clone())
            .collect()
    }

    fn domain_record(port: Option<u16>) -> RData<'static> {
        let mut https = SVCB::new(10, Name::new("hs.example.com").unwrap());
        if let Some(port) = port {
            https.set_port(port);
        }
        RData::HTTPS(HTTPS(https))
    }

    #[test]
    fn dual_route_packet_advertises_both_endpoints() {
        let pkdns = PkdnsToml {
            icann_domain: Some("hs.example.com".parse().unwrap()),
            public_pubky_tls_port: Some(9443),
            ..PkdnsToml::default()
        };
        let packet = create_signed_packet(&pkdns, &Keypair::random(), 8080, 8081).unwrap();
        let records = apex_records(&packet);
        let ip = Ipv4Addr::LOCALHOST.to_bits();
        let mut direct = SVCB::new(1, Name::new(".").unwrap());
        direct.set_port(9443);
        direct.set_ipv4hint(&[ip]);
        assert_eq!(records.len(), 3);
        assert!(records.contains(&RData::A(A { address: ip })));
        assert!(records.contains(&RData::HTTPS(HTTPS(direct))));
        assert!(records.contains(&domain_record(None)));
    }

    #[test]
    fn localhost_advertises_the_http_listener_port_for_browsers() {
        let packet =
            create_signed_packet(&PkdnsToml::default(), &Keypair::random(), 8080, 8081).unwrap();
        let mut localhost = SVCB::new(10, Name::new("localhost").unwrap());
        let port = 8080_u16.to_be_bytes();
        localhost.set_param(SVCParam::Unknown(HTTP_PORT, Cow::Borrowed(&port)));
        assert!(apex_records(&packet).contains(&RData::HTTPS(HTTPS(localhost))));
    }

    #[test]
    fn domain_only_packet_contains_just_the_https_record() {
        let keypair = Keypair::random();
        for (ip, configured_port, expected_port) in [
            ("127.0.0.1", None, None),
            ("2001:db8::1", Some(443), None),
            ("127.0.0.1", Some(8443), Some(8443)),
        ] {
            let pkdns = PkdnsToml {
                publish_pubky_tls: false,
                public_ip: ip.parse().unwrap(),
                public_pubky_tls_port: Some(9443),
                icann_domain: Some("hs.example.com".parse().unwrap()),
                public_icann_http_port: configured_port,
                ..PkdnsToml::default()
            };
            let packet = create_signed_packet(&pkdns, &keypair, 8080, 8081).unwrap();
            assert_eq!(packet.all_resource_records().count(), 1);
            let record = packet.resource_records(".").next().unwrap();
            assert_eq!(record.rdata, domain_record(expected_port));
            assert_eq!(record.ttl, 3600);
        }
    }

    #[test]
    fn direct_only_packet_uses_listener_port_and_ipv6_address() {
        let ip = Ipv6Addr::LOCALHOST;
        let pkdns = PkdnsToml {
            icann_domain: None,
            public_ip: ip.into(),
            ..PkdnsToml::default()
        };
        let packet = create_signed_packet(&pkdns, &Keypair::random(), 8080, 8081).unwrap();
        let records = apex_records(&packet);
        let mut direct = SVCB::new(1, Name::new(".").unwrap());
        direct.set_port(8081);
        direct.set_ipv6hint(&[ip.to_bits()]);
        assert_eq!(records.len(), 2);
        assert!(records.contains(&RData::AAAA(AAAA {
            address: ip.to_bits()
        })));
        assert!(records.contains(&RData::HTTPS(HTTPS(direct))));
    }
}
