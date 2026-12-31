// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! JAMNP-S certificate identities for the configured local trust domain.

use crate::Result;
use rustls::pki_types::CertificateDer;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

pub type Key = [u8; 32];

/// Read 52 successive low five-bit groups from the little-endian key.
pub fn name(key: &Key) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut result = String::with_capacity(53);
    result.push('e');
    let mut bits = 0u16;
    let mut available = 0;
    // Keep at most four pending bits before inserting the next byte.
    for &byte in key {
        bits |= u16::from(byte) << available;
        available += 8;
        // Consume complete symbols without reversing the bit order.
        while available >= 5 {
            result.push(ALPHABET[(bits & 31) as usize] as char);
            bits >>= 5;
            available -= 5;
        }
    }
    // The last group contains just bit 255.
    result.push(ALPHABET[bits as usize] as char);
    result
}

/// A configured pin always contains a validated key and exact leaf bytes.
#[derive(Clone)]
pub struct Peer {
    pub(crate) key: Key,
    pub(crate) cert: CertificateDer<'static>,
}

impl Peer {
    /// Verify the configured identity independently of certificate trust.
    pub fn new(key: Key, cert: CertificateDer<'static>) -> Result<Self> {
        let (rest, leaf) = X509Certificate::from_der(&cert).map_err(|_| "invalid X.509")?;
        let spki = leaf.public_key();
        // RFC 8410 requires absent parameters in all three identifiers.
        for algorithm in [&spki.algorithm, &leaf.signature_algorithm, &leaf.signature] {
            // Reject another signature scheme even for a pinned leaf.
            if algorithm.algorithm.to_id_string() != "1.3.101.112" || algorithm.parameters.is_some()
            {
                return Err("expected Ed25519".into());
            }
        }
        // Compare the entire unpadded public key with the asserted identity.
        if !rest.is_empty()
            || spki.subject_public_key.unused_bits != 0
            || spki.subject_public_key.data.as_ref() != key
            || leaf.signature_value.unused_bits != 0
            || leaf.signature_value.data.len() != 64
        {
            return Err("invalid peer certificate".into());
        }
        let san = leaf
            .subject_alternative_name()
            .map_err(|_| "ambiguous SAN")?
            .ok_or("missing SAN")?;
        // Reject multiple, non-DNS, wildcard and noncanonical names.
        let [GeneralName::DNSName(dns)] = san.value.general_names.as_slice() else {
            return Err("expected one DNS SAN".into());
        };
        // Require an exact lower-case name on inbound connections too.
        if *dns != name(&key) {
            return Err("wrong peer name".into());
        }
        Ok(Self { key, cert })
    }

    /// Return the verified key for application role lookup.
    pub fn key(&self) -> Key {
        self.key
    }
}
