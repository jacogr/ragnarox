// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Loopback QUIC transport for the local JAM test harness.

mod abi;
mod identity;
pub mod pull;
pub use identity::{Key, Peer, name};

use quinn::{
    ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    client::Resumption,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    version::TLS13,
};
use std::{
    net::{Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const HANDSHAKE: Duration = Duration::from_secs(5);

/// Authenticated metadata is independent of on-chain role authorization.
pub struct Link {
    connection: Connection,
    peer: Key,
    protocol: usize,
    initiator: bool,
}

impl Link {
    /// The peer identity comes from the exact authenticated leaf.
    pub fn peer(&self) -> Key {
        self.peer
    }
    /// Return the index in the local list of acceptable ALPN identifiers.
    pub fn protocol(&self) -> usize {
        self.protocol
    }
    /// Only this side may open a persistent announcement stream.
    pub fn initiator(&self) -> bool {
        self.initiator
    }
    /// Explicit shutdown also aborts outstanding streams.
    pub fn close(&self) {
        self.connection.close(0u32.into(), b"shutdown");
    }
}

/// One IPv6 loopback socket accepts connections and dials configured peers.
pub struct Node {
    endpoint: Endpoint,
    protocols: Vec<Vec<u8>>,
    peers: Vec<Peer>,
    client: rustls::ClientConfig,
    limits: Arc<TransportConfig>,
}

impl Node {
    /// Supply only public test identities and their configured trust roots.
    pub fn bind(
        port: u16,
        protocols: Vec<Vec<u8>>,
        own: Peer,
        secret: PrivateKeyDer<'static>,
        peers: Vec<Peer>,
        roots: RootCertStore,
    ) -> Result<Self> {
        // Every identity has one unambiguous leaf on this listener.
        for (i, peer) in peers.iter().enumerate() {
            // Self connections and alternate pins for the same key are invalid.
            if peer.key == own.key || peers[..i].iter().any(|other| other.key == peer.key) {
                return Err("duplicate or local identity".into());
            }
        }
        // Bound each identifier and its list before handing it to TLS.
        if protocols.is_empty()
            || protocols.len() > 2
            || protocols.iter().any(|p| p.is_empty() || p.len() > 255)
            || protocols.windows(2).any(|p| p[0] == p[1])
        {
            return Err("invalid ALPN configuration".into());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = Arc::new(roots);
        let verifier =
            WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone()).build()?;
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![own.cert.clone()], secret.clone_key())?;
        server.alpn_protocols = protocols.clone();
        server.max_early_data_size = 0;
        server.send_tls13_tickets = 0;
        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![own.cert], secret)?;
        client.enable_early_data = false;
        client.resumption = Resumption::disabled();

        let mut limits = TransportConfig::default();
        limits
            .max_concurrent_uni_streams(0u32.into())
            .max_concurrent_bidi_streams(32u32.into())
            .stream_receive_window((256u32 << 10).into())
            .receive_window((2u32 << 20).into())
            .send_window(2 << 20)
            .datagram_receive_buffer_size(None);
        let limits = Arc::new(limits);
        let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server)?));
        config
            .transport_config(limits.clone())
            .max_incoming(32)
            .migration(false);
        let endpoint = Endpoint::server(config, (Ipv6Addr::LOCALHOST, port).into())?;
        Ok(Self {
            endpoint,
            protocols,
            peers,
            client,
            limits,
        })
    }

    /// Return the actual endpoint when the OS assigned an ephemeral port.
    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Require both normal TLS authentication and exact configured leaf equality.
    fn admit(&self, connection: Connection, expected: Option<Key>) -> Result<Link> {
        let certs = connection
            .peer_identity()
            .ok_or("missing peer")?
            .downcast::<Vec<CertificateDer<'static>>>()
            .map_err(|_| "wrong peer type")?;
        let leaf = certs.first().ok_or("missing leaf")?;
        let peer = self
            .peers
            .iter()
            .find(|peer| peer.cert == *leaf)
            .ok_or("unlisted peer")?;
        // An outbound connection must authenticate the intended destination.
        if expected.is_some_and(|key| key != peer.key) {
            return Err("unexpected peer".into());
        }
        let data = connection
            .handshake_data()
            .ok_or("missing handshake")?
            .downcast::<HandshakeData>()
            .map_err(|_| "wrong handshake type")?;
        let protocol = data.protocol.ok_or("missing ALPN")?;
        let index = self
            .protocols
            .iter()
            .position(|p| p == &protocol)
            .ok_or("wrong ALPN")?;
        Ok(Link {
            connection,
            peer: peer.key,
            protocol: index,
            initiator: expected.is_some(),
        })
    }

    /// Bound both the next incoming attempt and the TLS handshake.
    pub async fn accept(&self) -> Result<Link> {
        let incoming = timeout(HANDSHAKE, self.endpoint.accept())
            .await?
            .ok_or("endpoint closed")?;
        // Never admit a peer outside the configured local test network.
        if !incoming.remote_address().ip().is_loopback() {
            incoming.refuse();
            return Err("nonlocal peer".into());
        }
        self.admit(timeout(HANDSHAKE, incoming).await??, None)
    }

    /// Offer exactly one negotiated profile and the derived destination name.
    pub async fn dial(&self, addr: SocketAddr, key: Key, protocol: usize) -> Result<Link> {
        // Check the literal address before initiating any connection.
        if !addr.ip().is_loopback() || !self.peers.iter().any(|peer| peer.key == key) {
            return Err("unconfigured destination".into());
        }
        let protocol = self
            .protocols
            .get(protocol)
            .ok_or("invalid ALPN selection")?;
        let mut tls = self.client.clone();
        tls.alpn_protocols = vec![protocol.clone()];
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        config.transport_config(self.limits.clone());
        let attempt = self.endpoint.connect_with(config, addr, &name(&key))?;
        self.admit(timeout(HANDSHAKE, attempt).await??, Some(key))
    }
}

#[cfg(test)]
mod tests;
