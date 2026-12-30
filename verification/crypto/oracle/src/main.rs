// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use ed25519_zebra::{Signature, VerificationKey};
use std::io::{self, Read, Write};

// Accept a row only when both inputs parse and the independent verifier agrees.
fn verify(key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    // Invalid encodings and lengths have the same verdict as a bad signature.
    match (
        VerificationKey::try_from(key),
        Signature::from_slice(signature),
    ) {
        (Ok(vk), Ok(sig)) => vk.verify(&sig, message).is_ok(),
        _ => false,
    }
}

// Read a length-prefixed slice from the offline runner.
fn field<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let len = u32::from_le_bytes(size) as usize;
    // Refuse a partial row instead of reporting a cryptographic rejection.
    if len > input.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let (value, rest) = input.split_at(len);
    *input = rest;
    Ok(value)
}

// Return one verdict byte per complete key, signature and message triple.
fn main() -> io::Result<()> {
    // Emit the same canonical encodings as Zebra 4.1.0 tests/small_order.rs.
    if std::env::args().nth(1).as_deref() == Some("points") {
        let mut out = io::stdout().lock();
        // Keep the upstream constant ordering for the fixture matrix.
        for point in &curve25519_dalek::constants::EIGHT_TORSION {
            out.write_all(point.compress().as_bytes())?;
        }
        return Ok(());
    }
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data)?;
    let mut input = data.as_slice();
    let mut output = Vec::new();
    // The host checks both the verdict count and every individual result.
    while !input.is_empty() {
        let key = field(&mut input)?;
        let signature = field(&mut input)?;
        let message = field(&mut input)?;
        output.push(u8::from(verify(key, signature, message)));
    }
    io::stdout().write_all(&output)
}
