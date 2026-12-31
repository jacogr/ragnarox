// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Only the deterministic public Tiny Ed25519 test identities are used.

use super::*;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::pki_types::PrivatePkcs8KeyDer;

/// Encode the same public PKCS#8 test seeds as verification/validator/edkeys.py.
fn fixture(index: u8) -> (Key, KeyPair, PrivateKeyDer<'static>) {
    let mut der = vec![48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];
    der.extend_from_slice(&[index + 1; 32]);
    let seed = PrivatePkcs8KeyDer::from(der);
    let pair = KeyPair::from_pkcs8_der_and_sign_algo(&seed, &PKCS_ED25519).unwrap();
    (pair.public_key_raw().try_into().unwrap(), pair, seed.into())
}

/// Issue an exact test leaf. The serial lets two leaves share a key.
fn certificate(pair: &KeyPair, names: Vec<String>, serial: u64) -> CertificateDer<'static> {
    let mut params = CertificateParams::new(names).unwrap();
    params.serial_number = Some(serial.into());
    params.self_signed(pair).unwrap().der().clone()
}

/// Construct a pinned fixture from the same material used for TLS.
fn peer(index: u8, serial: u64) -> Peer {
    let (key, pair, _) = fixture(index);
    Peer::new(key, certificate(&pair, vec![name(&key)], serial)).unwrap()
}

/// Allow a different trust root list from the exact application pins.
fn node(index: u8, protocols: &[&[u8]], pins: Vec<Peer>, trusted: &[Peer]) -> Node {
    let mut roots = RootCertStore::empty();
    // Trust only the explicitly supplied test certificates.
    for p in trusted {
        roots.add(p.cert.clone()).unwrap();
    }
    Node::bind(
        0,
        protocols.iter().map(|p| p.to_vec()).collect(),
        peer(index, 1),
        fixture(index).2,
        pins,
        roots,
    )
    .unwrap()
}

/// Compare with an independent little-endian integer expansion.
#[test]
fn exact_name_and_identity() {
    let (key, pair, _) = fixture(0);
    assert_eq!(
        name(&key),
        "ekech6otoji4lz6lk3olyd5wlstspwe4x5affrnm6udcda26bpdxa"
    );
    assert_eq!(name(&[255; 32]), format!("e{}b", "7".repeat(51)));
    let cert = certificate(&pair, vec![name(&key)], 1);
    assert_eq!(Peer::new(key, cert.clone()).unwrap().key(), key);
    assert!(Peer::new(fixture(1).0, cert.clone()).is_err());
    let mut extra = cert.to_vec();
    extra.push(0);
    assert!(Peer::new(key, extra.into()).is_err());
    // DNS comparison must also be exact on the accepting endpoint.
    for names in [
        vec![],
        vec!["localhost".into()],
        vec![name(&key).to_uppercase()],
        vec![name(&key), name(&key)],
    ] {
        assert!(Peer::new(key, certificate(&pair, names, 1)).is_err());
    }
    let mut scheme = cert.to_vec();
    // Change the outer Ed25519 identifier while retaining the same subject.
    let oid = scheme
        .windows(5)
        .rposition(|w| w == [6, 3, 43, 101, 112])
        .unwrap();
    scheme[oid + 4] = 113;
    assert!(Peer::new(key, scheme.into()).is_err());
}

/// Check both identities and ALPN selection on one socket per node.
#[tokio::test]
async fn mutual_and_reconnect() {
    let protocols: &[&[u8]] = &[b"jamnp-s/1/01234567", b"jamnp-s/1/01234567/builder"];
    let a = peer(0, 1);
    let b = peer(1, 1);
    let left = node(0, protocols, vec![b.clone()], std::slice::from_ref(&b));
    let right = node(1, protocols, vec![a.clone()], std::slice::from_ref(&a));
    // Exercise both slot preferences and reconnection after shutdown.
    for protocol in [0, 1, 0] {
        let (dial, listen) = tokio::join!(
            left.dial(right.address().unwrap(), b.key, protocol),
            right.accept()
        );
        let client = dial.unwrap();
        let server = listen.unwrap();
        assert_eq!((client.peer(), server.peer()), (b.key, a.key));
        assert_eq!((client.protocol(), server.protocol()), (protocol, protocol));
        assert!(client.initiator() && !server.initiator());
        client.close();
        timeout(HANDSHAKE, server.connection.closed())
            .await
            .unwrap();
    }
    assert!(
        left.dial("[2001:db8::1]:4000".parse().unwrap(), b.key, 0)
            .await
            .is_err()
    );
    assert!(left.dial(right.address().unwrap(), a.key, 0).await.is_err());
    assert!(left.dial(right.address().unwrap(), b.key, 2).await.is_err());
}

/// A valid certificate chain alone cannot authorize an unknown leaf.
#[tokio::test]
async fn reject_wrong_pin_or_profile() {
    let a = peer(0, 1);
    let b = peer(1, 1);
    let protocol: &[&[u8]] = &[b"jamnp-s/1/01234567"];
    // Vary one side's exact pin while the TLS roots still authenticate both.
    for (inbound, left_serial, right_serial) in [(true, 1, 2), (false, 2, 1)] {
        let left = node(
            0,
            protocol,
            vec![peer(1, left_serial)],
            std::slice::from_ref(&b),
        );
        let right = node(
            1,
            protocol,
            vec![peer(0, right_serial)],
            std::slice::from_ref(&a),
        );
        let (dial, listen) = tokio::join!(
            left.dial(right.address().unwrap(), b.key, 0),
            right.accept()
        );
        assert_eq!((dial.is_err(), listen.is_err()), (!inbound, inbound));
    }
    let left = node(0, protocol, vec![b.clone()], std::slice::from_ref(&b));
    let right = node(
        1,
        &[b"jamnp-s/1/01234568"],
        vec![a.clone()],
        std::slice::from_ref(&a),
    );
    let (dial, listen) = tokio::join!(
        left.dial(right.address().unwrap(), b.key, 0),
        right.accept()
    );
    assert!(dial.is_err() && listen.is_err());
}

/// Exact pins still require normal certificate trust on both endpoints.
#[tokio::test]
async fn untrusted_root() {
    let a = peer(0, 1);
    let b = peer(1, 1);
    let other = peer(2, 1);
    let protocols: &[&[u8]] = &[b"fixture"];
    let left = node(0, protocols, vec![b.clone()], std::slice::from_ref(&b));
    let right = node(1, protocols, vec![a.clone()], std::slice::from_ref(&other));
    let (_, inbound) = tokio::join!(
        left.dial(right.address().unwrap(), b.key, 0),
        right.accept()
    );
    assert!(inbound.is_err());
    let left = node(0, protocols, vec![b.clone()], std::slice::from_ref(&other));
    let right = node(1, protocols, vec![a.clone()], std::slice::from_ref(&a));
    let (outbound, _) = tokio::join!(
        left.dial(right.address().unwrap(), b.key, 0),
        right.accept()
    );
    assert!(outbound.is_err());
}
