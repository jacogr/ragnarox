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
pub(crate) fn peer(index: u8, serial: u64) -> Peer {
    let (key, pair, _) = fixture(index);
    Peer::new(key, certificate(&pair, vec![name(&key)], serial)).unwrap()
}

/// Allow a different trust root list from the exact application pins.
pub(crate) fn node(index: u8, protocols: &[&[u8]], pins: Vec<Peer>, trusted: &[Peer]) -> Node {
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

use crate::pull::{CHUNK, Driver, End, Event};

/// Poll without introducing a sleep per connection or stream.
fn ready(
    left: &mut Driver,
    right: &mut Driver,
    mut attempt: impl FnMut(&mut Driver, &mut Driver) -> Event,
) -> Event {
    let start = std::time::Instant::now();
    // Bound a test failure even when no network activity occurs.
    loop {
        assert!(start.elapsed() < HANDSHAKE);
        left.pump(0).unwrap();
        right.pump(0).unwrap();
        let event = attempt(left, right);
        // Return the first terminal or progress event unchanged.
        if event != Event::Pending {
            return event;
        }
    }
}

/// Establish independent runtime owners and poll their retained operations.
fn connected() -> (Driver, u64, Driver, u64) {
    let a = peer(0, 1);
    let b = peer(1, 1);
    let mut left = Driver::new(|| {
        Ok(node(
            0,
            &[b"test"],
            vec![b.clone()],
            std::slice::from_ref(&b),
        ))
    })
    .unwrap();
    let mut right = Driver::new(|| {
        Ok(node(
            1,
            &[b"test"],
            vec![a.clone()],
            std::slice::from_ref(&a),
        ))
    })
    .unwrap();
    let dial = left
        .start(Some((right.address().unwrap(), b.key, 0)))
        .unwrap();
    let listen = right.start(None).unwrap();
    assert!(left.start_stream(dial, true).is_none());
    let peer_key = a.key;
    let event = ready(&mut left, &mut right, |a, b| {
        let incoming = b.link(listen);
        let outgoing = a.link(dial);
        // Both admitted identities must be stable across repeated polls.
        if incoming == Event::Pending || outgoing == Event::Pending {
            return Event::Pending;
        }
        assert_eq!(
            incoming,
            Event::Connected {
                peer: peer_key,
                protocol: 0,
                initiator: false
            }
        );
        outgoing
    });
    assert_eq!(
        event,
        Event::Connected {
            peer: b.key,
            protocol: 0,
            initiator: true
        }
    );
    (left, dial, right, listen)
}

/// Repeated stream polls must retain a single operation and preserve bytes.
#[test]
fn independent_streams() {
    let (mut a, dial, mut b, listen) = connected();
    let stalled = a.start_stream(dial, true).unwrap();
    let blocked = b.start_stream(listen, false).unwrap();
    let id = ready(&mut a, &mut b, |a, _| a.stream(stalled));
    assert_eq!(a.stream(stalled), id);
    assert_eq!(b.stream(blocked), Event::Pending);
    let payload = vec![42; CHUNK + 100];
    let mut sent = 0;
    // Leave the peer unread until flow control prevents further progress.
    loop {
        // Every successful poll accepts a bounded positive prefix.
        match a.send(stalled, &payload) {
            Event::Data(n) => {
                assert!((1..=CHUNK).contains(&n));
                sent += n;
            }
            Event::Pending => break,
            event => panic!("{event:?}"),
        }
        assert!(sent <= 2 << 20);
    }
    assert!(sent > 0);
    assert_eq!(ready(&mut a, &mut b, |_, b| b.stream(blocked)), id);
    let next = a.start_stream(dial, true).unwrap();
    let other = b.start_stream(listen, false).unwrap();
    let second = ready(&mut a, &mut b, |a, _| a.stream(next));
    assert_ne!(second, id);
    assert_eq!(
        ready(&mut a, &mut b, |a, _| a.send(next, b"abcdef")),
        Event::Data(6)
    );
    a.end(next, End::Finish).unwrap();
    assert_eq!(ready(&mut a, &mut b, |_, b| b.stream(other)), second);
    let mut out = [0; 2];
    // Multiple short reads must preserve the complete sequence.
    for expected in [b"ab", b"cd", b"ef"] {
        assert_eq!(
            ready(&mut a, &mut b, |_, b| b.receive(other, &mut out)),
            Event::Data(2)
        );
        assert_eq!(&out, expected);
    }
    assert_eq!(
        ready(&mut a, &mut b, |_, b| b.receive(other, &mut out)),
        Event::Fin
    );
    assert_eq!(a.receive(next, &mut out), Event::Pending);
    assert_eq!(
        ready(&mut a, &mut b, |a, _| a.sent(next)),
        Event::Acknowledged
    );
    b.end(other, End::Reset(91)).unwrap();
    assert_eq!(
        ready(&mut a, &mut b, |a, _| a.receive(next, &mut out)),
        Event::Reset(91)
    );
    b.end(blocked, End::Stop(73)).unwrap();
    assert_eq!(
        ready(&mut a, &mut b, |a, _| a.send(stalled, b"!")),
        Event::Stopped(73)
    );
    assert!(a.close(stalled));
    assert!(!a.close(stalled));
    assert!(a.close(dial));
    assert_eq!(a.stream(next), Event::Error);
    assert_eq!(
        ready(&mut a, &mut b, |_, b| {
            let status = b.link(listen);
            // Wait for explicit transport closure instead of treating FIN as disconnect.
            if matches!(status, Event::Connected { .. }) {
                return Event::Pending;
            }
            status
        }),
        Event::Closed
    );
}

/// Closed halves must never turn cancellation into a clean FIN or delivery.
#[test]
fn cancelled_halves_stay_cancelled() {
    let (mut a, dial, mut b, listen) = connected();
    let tx = a.start_stream(dial, true).unwrap();
    let rx = b.start_stream(listen, false).unwrap();
    let id = ready(&mut a, &mut b, |a, _| a.stream(tx));
    assert_eq!(a.send(tx, b"x"), Event::Data(1));
    assert_eq!(ready(&mut a, &mut b, |_, b| b.stream(rx)), id);
    let mut byte = [0];
    assert_eq!(
        ready(&mut a, &mut b, |_, b| b.receive(rx, &mut byte)),
        Event::Data(1)
    );
    assert_eq!(a.receive(tx, &mut byte), Event::Pending);
    a.end(tx, End::Stop(7)).unwrap();
    assert_eq!(a.receive(tx, &mut byte), Event::Error);
    a.end(tx, End::Reset(9)).unwrap();
    assert_eq!(
        ready(&mut a, &mut b, |_, b| b.receive(rx, &mut byte)),
        Event::Reset(9)
    );
    assert_eq!(ready(&mut a, &mut b, |_, b| b.sent(rx)), Event::Stopped(7));
    // Keep polling after QUIC has released the underlying halves.
    for _ in 0..30 {
        a.pump(1).unwrap();
        b.pump(1).unwrap();
        assert_eq!(a.sent(tx), Event::Error);
        assert_eq!(a.receive(tx, &mut byte), Event::Error);
        assert_eq!(b.receive(rx, &mut byte), Event::Reset(9));
        assert_eq!(b.sent(rx), Event::Stopped(7));
    }
    assert!(a.end(tx, End::Finish).is_err());
    assert!(b.end(rx, End::Stop(0)).is_err());
}
