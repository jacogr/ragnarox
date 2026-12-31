// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public BEEFY verification only. The caller authenticates the posterior,
//! roster association and any enrollment manifest outside these primitives.

mod aggregate;

use ark_ff::Zero;
use sha2::Sha256;
use w3f_bls::{
    DoubleNuggetPublicKey, Message, NuggetBLSnCPPoP, NuggetPublicKey, NuggetSignature,
    ProofOfPossession, SerializableToBytes, Signature, TinyBLS381,
};

type Key = DoubleNuggetPublicKey<TinyBLS381>;
type Proof = NuggetBLSnCPPoP<TinyBLS381>;
type Individual = NuggetSignature<TinyBLS381>;

// Require one canonical compressed value including the entire input.
fn decode<T: SerializableToBytes>(bytes: &[u8]) -> Option<T> {
    // The dependency accepts streams of consecutive values.
    if bytes.len() != T::SERIALIZED_BYTES_SIZE {
        return None;
    }
    let decoded = T::from_bytes(bytes).ok()?;
    (decoded.to_bytes() == bytes).then_some(decoded)
}

// Both representations must be usable. The checked decoder validates subgroups.
fn key(bytes: &[u8]) -> Option<Key> {
    let point = decode::<Key>(bytes)?;
    (!point.0.is_zero() && !point.1.is_zero()).then_some(point)
}

// Preserve the exact context boundary used by the public JAM fixture.
fn message(bytes: &[u8]) -> Option<Message> {
    let data = bytes.strip_prefix(b"jam_beefy")?;
    (data.len() == 32).then(|| Message::new(b"jam_beefy", data))
}

// Return the checked share so aggregate construction uses the very same point.
fn share(key: &Key, msg: &Message, bytes: &[u8]) -> Option<Individual> {
    let sig = decode::<Individual>(bytes)?;
    (!sig.0.is_zero()
        && Signature::<TinyBLS381>(sig.0).verify(msg, &key.to_bls_public_key())
        && key.verify(msg, &sig))
    .then_some(sig)
}

/// Verify both the basic signature under G2 and the proof under G1.
/// Individual verification never grants aggregate enrollment.
pub fn verify(public: &[u8], preimage: &[u8], signature: &[u8]) -> bool {
    // Reject malformed inputs before any pairing.
    let (Some(key), Some(msg)) = (key(public), message(preimage)) else {
        return false;
    };
    share(&key, &msg, signature).is_some()
}

// Keep the checked key available to the same-message aggregator.
fn proven_key(public: &[u8], proof: &[u8]) -> Option<Key> {
    let key = key(public)?;
    let proof = decode::<Proof>(proof)?;
    (!proof.0.0.is_zero() && ProofOfPossession::<TinyBLS381, Sha256, Key>::verify(&proof, &key))
        .then_some(key)
}

/// Check possession of the supplied double key, independently of local identity.
pub fn possession(public: &[u8], proof: &[u8]) -> bool {
    proven_key(public, proof).is_some()
}

#[cfg(test)]
mod tests;

// Keep all dependency errors on this side of the foreign call.
fn checked(action: impl FnOnce() -> bool + std::panic::UnwindSafe) -> u8 {
    u8::from(std::panic::catch_unwind(action).unwrap_or(false))
}

/// Verify a single public BEEFY signature.
///
/// # Safety
/// Non-null inputs must point to immutable arrays of the declared byte
/// lengths for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bls_verify(
    public: *const [u8; 144],
    preimage: *const [u8; 41],
    signature: *const [u8; 112],
) -> u8 {
    // Refuse missing ranges before borrowing the fixed-width inputs.
    if public.is_null() || preimage.is_null() || signature.is_null() {
        return 0;
    }
    // SAFETY: the foreign caller guarantees the three readable extents.
    checked(|| unsafe { verify(&*public, &*preimage, &*signature) })
}

/// Check one proof of possession without granting enrollment.
///
/// # Safety
/// Non-null inputs must point to immutable arrays of the declared byte
/// lengths for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bls_possession(
    public: *const [u8; 144],
    proof: *const [u8; 112],
) -> u8 {
    // A missing proof is never evidence of possession.
    if public.is_null() || proof.is_null() {
        return 0;
    }
    // SAFETY: the foreign caller guarantees both readable extents.
    checked(|| unsafe { possession(&*public, &*proof) })
}
