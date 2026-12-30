// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public verification only. The caller owns all buffers. See README.md.

use ark_vrf::{
    CanonicalDeserializeExact,
    reexports::ark_serialize::CanonicalSerialize,
    suites::bandersnatch::{
        Input, Output, PcsParams, Public, RingCommitment, RingProof, RingSetup, ThinProof, VrfIo,
    },
};
use sha2::{Digest, Sha256};
use std::{panic::catch_unwind, slice, sync::OnceLock};

static TINY: OnceLock<RingSetup> = OnceLock::new();
static FULL: OnceLock<RingSetup> = OnceLock::new();

const SRS_SIZE: usize = 590320;
const SRS_DIGEST: [u8; 32] = [
    0x1d, 0x7d, 0x27, 0xe4, 0xf5, 0xf3, 0xc6, 0x19, 0x09, 0x89, 0xbe, 0xa5, 0x88, 0x03, 0x18, 0x0d,
    0x3e, 0x19, 0xf7, 0x25, 0xa5, 0x70, 0x69, 0x39, 0x2a, 0x40, 0x5a, 0xc7, 0x8b, 0x23, 0x3c, 0x7d,
];

// Select the profile capacity independently of the actual validator count.
fn setup(capacity: u64) -> Option<&'static OnceLock<RingSetup>> {
    // The pinned fixtures define only these two profiles.
    match capacity {
        6 => Some(&TINY),
        1023 => Some(&FULL),
        _ => None,
    }
}

// Borrow an exact foreign range for this call only. The caller ensures validity.
unsafe fn bytes<'a>(ptr: *const u8, size: u64) -> Option<&'a [u8]> {
    // An empty message may have a null address.
    if size == 0 {
        return Some(&[]);
    }
    // Rust slices require a non-null address and a representable byte extent.
    if ptr.is_null() || size > isize::MAX as u64 {
        return None;
    }
    // SAFETY: the foreign caller provides the specified readable extent.
    Some(unsafe { slice::from_raw_parts(ptr, size as usize) })
}

// Keep panics and ordinary validation errors on the Rust side of the ABI.
fn checked(action: impl FnOnce() -> Option<()> + std::panic::UnwindSafe) -> u8 {
    u8::from(matches!(catch_unwind(action), Ok(Some(()))))
}

// Copy only a completed value into a separate destination.
unsafe fn publish<const N: usize>(dst: *mut u8, result: [u8; N]) -> Option<()> {
    // Reject a missing output instead of discarding a successful verification.
    if dst.is_null() {
        return None;
    }
    // SAFETY: the caller supplies N writable bytes disjoint from the inputs.
    unsafe { dst.copy_from_nonoverlapping(result.as_ptr(), N) };
    Some(())
}

/// Authenticate the pinned SRS before caching a checked, immutable ring setup.
///
/// # Safety
/// The source must be readable for the supplied length during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bander_init(capacity: u64, src: *const u8, len: u64) -> u8 {
    checked(|| {
        let cell = setup(capacity)?;
        // Require the exact Zcash SRS even on repeated initializations.
        if len != SRS_SIZE as u64 {
            return None;
        }
        // SAFETY: covered by the caller's SRS range contract.
        let data = unsafe { bytes(src, len) }?;
        // Never allow a caller to change the trusted parameters.
        if <[u8; 32]>::from(Sha256::digest(data)) != SRS_DIGEST {
            return None;
        }
        // Concurrent callers can publish only equivalent authenticated setups.
        if cell.get().is_none() {
            let pcs = PcsParams::deserialize_uncompressed_exact(data).ok()?;
            let context = RingSetup::from_pcs_params(capacity as usize, pcs).ok()?;
            let _ = cell.set(context);
        }
        Some(())
    })
}

/// Commit the ordered sequence of compressed Bandersnatch public keys.
///
/// # Safety
/// Supply count times 32 readable bytes and a separate 144-byte destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bander_commit(
    capacity: u64,
    src: *const u8,
    count: u64,
    dst: *mut u8,
) -> u8 {
    checked(|| {
        let context = setup(capacity)?.get()?;
        // The native caller also enforces the protocol's validator count rules.
        if count == 0 || count > capacity {
            return None;
        }
        // SAFETY: capacity bounds the multiplication and the source is borrowed.
        let data = unsafe { bytes(src, count * 32) }?;
        // Gray Paper bandersnatch.tex requires padding for unrepresentable keys.
        let keys = data
            .chunks_exact(32)
            .map(|p| Public::deserialize_compressed_exact(p).unwrap_or_else(|_| Public::padding()));
        let root = context.verifier_key(keys).ok()?.commitment();
        let mut encoded = Vec::with_capacity(144);
        root.serialize_compressed(&mut encoded).ok()?;
        // SAFETY: the ABI requires 144 writable bytes.
        unsafe { publish::<144>(dst, encoded.try_into().ok()?) }
    })
}

/// Verify one ticket against a compressed commitment, with empty auxiliary data.
///
/// # Safety
/// Supply readable 144-byte root, 784-byte signature, input of len bytes and
/// a separate 32-byte destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bander_ring(
    capacity: u64,
    root: *const u8,
    src: *const u8,
    len: u64,
    sig: *const u8,
    dst: *mut u8,
) -> u8 {
    checked(|| {
        let context = setup(capacity)?.get()?;
        // SAFETY: the three borrowed views have the extents specified above.
        let (r, x, s) = unsafe { (bytes(root, 144)?, bytes(src, len)?, bytes(sig, 784)?) };
        let commitment = RingCommitment::deserialize_compressed_exact(r).ok()?;
        let key = context.verifier_key_from_commitment(commitment);
        let verifier = context.ring_context().ring_verifier(key);
        let input = Input::new(x).ok()?;
        let output = Output::deserialize_compressed_exact(&s[..32]).ok()?;
        let proof = RingProof::deserialize_compressed_exact(&s[32..]).ok()?;
        proof.verify(VrfIo { input, output }, [], &verifier).ok()?;
        // SAFETY: the ABI requires 32 writable bytes.
        unsafe { publish(dst, output.hash::<32>()) }
    })
}

/// Verify a Thin VRF proof over the exact context and message.
///
/// # Safety
/// Supply a 32-byte public key, a 96-byte signature, readable context and
/// message slices, and a separate 32-byte destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_bander_thin(
    key: *const u8,
    src: *const u8,
    len: u64,
    msg: *const u8,
    size: u64,
    sig: *const u8,
    dst: *mut u8,
) -> u8 {
    checked(|| {
        // SAFETY: the caller supplies all four readable extents.
        let (k, x, m, s) = unsafe {
            (
                bytes(key, 32)?,
                bytes(src, len)?,
                bytes(msg, size)?,
                bytes(sig, 96)?,
            )
        };
        let pk = Public::deserialize_compressed_exact(k).ok()?;
        let input = Input::new(x).ok()?;
        let output = Output::deserialize_compressed_exact(&s[..32]).ok()?;
        let proof = ThinProof::deserialize_compressed_exact(&s[32..]).ok()?;
        proof.verify(VrfIo { input, output }, m, &pk).ok()?;
        // SAFETY: the ABI requires 32 writable bytes.
        unsafe { publish(dst, output.hash::<32>()) }
    })
}
