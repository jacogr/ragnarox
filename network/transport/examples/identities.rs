// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Emit only reproducible public fixtures shared by the loopback backends.

use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::io::{self, Write};

/// Generate one public identity following verification/validator/edkeys.py.
fn identity(index: u32) -> io::Result<()> {
    // Preserve the Tiny seed convention, extending it without truncation.
    let mut der = vec![48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32];
    // The first six positions use one repeated byte.
    if index < 6 {
        der.extend_from_slice(&[index as u8 + 1; 32]);
    // The remaining positions repeat a one-based little-endian word.
    } else {
        der.extend_from_slice(&(index + 1).to_le_bytes().repeat(8));
    }
    let seed = PrivatePkcs8KeyDer::from(der.as_slice());
    let pair = KeyPair::from_pkcs8_der_and_sign_algo(&seed, &PKCS_ED25519).unwrap();
    let key = pair.public_key_raw();
    // Independently address the 52 little-endian bit groups.
    let mut name = String::from("e");
    // The last group uses zero padding.
    for bit in (0..256).step_by(5) {
        let word = u16::from(key[bit / 8]) | (u16::from(*key.get(bit / 8 + 1).unwrap_or(&0)) << 8);
        let value = (word >> (bit % 8)) & 31;
        name.push(b"abcdefghijklmnopqrstuvwxyz234567"[usize::from(value)] as char);
    }
    let mut params = CertificateParams::new(vec![name]).unwrap();
    params.serial_number = Some(u64::from(index + 1).into());
    let cert = params.self_signed(&pair).unwrap();
    let mut output = io::stdout().lock();
    // Prefix each field independently so all consumers can check lengths.
    for field in [key, der.as_slice(), cert.der().as_ref()] {
        output.write_all(&u16::try_from(field.len()).unwrap().to_le_bytes())?;
        output.write_all(field)?;
    }
    Ok(())
}

/// Accept only public JAM fixture positions, never caller-provided seeds.
fn main() -> io::Result<()> {
    // Preserve the requested order in the output.
    for value in std::env::args().skip(1) {
        let index = value
            .parse::<u32>()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        // Both profiles end before index 1023.
        if index >= 1023 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        identity(index)?;
    }
    Ok(())
}
