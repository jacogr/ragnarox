// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Same-message aggregation for explicit, proven keys only. The native
//! caller separately authenticates roster membership and signer positions.

use super::{Sha256, Signature, TinyBLS381, checked, decode, message, proven_key, share};
use ark_ff::Zero;
use std::collections::BTreeSet;
use w3f_bls::{NuggetPublicKey, SerializableToBytes};
use w3f_bls::{Signed, pop_aggregator::SignatureAggregatorAssumingPoP};

const MEMBER: usize = 144 + 112;
const SIGNED: usize = MEMBER + 112;

// Each row is a double key and proof, followed by a double signature
// when constructing an aggregate. Never trust a caller's "PoP checked" bit.
fn group(input: &[u8], rows: &[u8], supplied: Option<&[u8]>) -> Option<[u8; 48]> {
    let msg = message(input)?;
    // Verification receives one detached aggregate instead of individual signatures.
    let width = if supplied.is_some() { MEMBER } else { SIGNED };
    // Bound all indexing and set allocation by the Full profile.
    if rows.is_empty() || rows.len() > width * 1023 || !rows.len().is_multiple_of(width) {
        return None;
    }
    let mut batch = SignatureAggregatorAssumingPoP::<TinyBLS381>::new();
    let mut seen = BTreeSet::new();
    // Reject repeated identities before granting any aggregate coverage.
    for row in rows.chunks_exact(width) {
        let public = &row[..144];
        // A repeated key cannot contribute a second share.
        if !seen.insert(public) {
            return None;
        }
        let pk = proven_key(public, &row[144..MEMBER])?;
        // Construction also requires the full individual proof for this message.
        if supplied.is_none() {
            let sig = share(&pk, &msg, &row[MEMBER..])?;
            batch.add_signature(&Signature(sig.0));
        }
        batch.add_message_n_publickey(
            &msg,
            &(
                pk.to_bls_public_key(),
                pk.to_public_key_in_signature_group(),
            ),
        );
    }
    // A received aggregate must itself be an exact canonical signature.
    if let Some(bytes) = supplied {
        batch.add_signature(&decode::<Signature<TinyBLS381>>(bytes)?);
    }
    let signature = (&batch).signature();
    // Apply the same nonidentity and verification policy in both directions.
    if signature.0.is_zero() || !batch.verify_using_aggregated_auxiliary_public_keys::<Sha256>() {
        return None;
    }
    signature.to_bytes().try_into().ok()
}

// Check the range before constructing a slice of untrusted length.
unsafe fn rows<'a>(data: *const u8, len: u64) -> Option<&'a [u8]> {
    // Limit foreign memory access even when called outside the native adapter.
    if data.is_null() || len == 0 || len > (1023 * SIGNED) as u64 {
        return None;
    }
    // SAFETY: the foreign caller guarantees this limited readable range.
    Some(unsafe { std::slice::from_raw_parts(data, len as usize) })
}

/// Check all shares and return their verified 48-byte aggregate on success.
///
/// # Safety
/// Supply live input arrays, len readable row bytes and disjoint writable
/// output. All ranges must remain valid throughout the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bls_combine(
    input: *const [u8; 41],
    data: *const u8,
    len: u64,
    out: *mut [u8; 48],
) -> u8 {
    // Refuse absent fixed-width buffers before use.
    if input.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller supplies the input ranges and separate destination.
    checked(|| unsafe {
        // Publish only after the combined signature has verified.
        let Some(value) = rows(data, len).and_then(|r| group(&*input, r, None)) else {
            return false;
        };
        out.write(value);
        true
    })
}

/// Check one aggregate for all listed key and proof pairs.
///
/// # Safety
/// Supply live immutable input arrays and len readable row bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bls_check_group(
    input: *const [u8; 41],
    data: *const u8,
    len: u64,
    sig: *const [u8; 48],
) -> u8 {
    // Both fixed-width inputs are mandatory.
    if input.is_null() || sig.is_null() {
        return 0;
    }
    // SAFETY: the caller supplies the readable input ranges.
    checked(|| unsafe {
        rows(data, len)
            .and_then(|r| group(&*input, r, Some(&*sig)))
            .is_some()
    })
}
