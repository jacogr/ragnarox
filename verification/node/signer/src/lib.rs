// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static links for the explicitly selected public Tiny fixture.

use rx_bandersnatch as bander;
pub use rx_bls::{rx_bls_possession, rx_bls_verify};

use ark_vrf::{
    reexports::ark_serialize::CanonicalSerialize,
    suites::bandersnatch::{Input, Secret},
};
use sha2::Sha256;
use w3f_bls::{
    DoubleNuggetPublicKey, Keypair, Message, NuggetBLS, NuggetBLSnCPPoP,
    ProofOfPossessionGenerator, SecretKey, SerializableToBytes, TinyBLS381,
};

use std::{panic::catch_unwind, slice};

/// Load the vendored, digest-checked public ring parameters.
#[unsafe(no_mangle)]
pub extern "C" fn rx_public_setup() -> u8 {
    let params = include_bytes!(
        "../../../../vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin"
    );
    // SAFETY: the complete immutable array is embedded in the binary.
    unsafe { bander::rx_bander_init(6, params.as_ptr(), params.len() as u64) }
}

/// Produce a Thin signature with one of six public test seeds.
///
/// # Safety
/// Both nonempty inputs are readable and disjoint from the writable 96-byte output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_public_thin(
    index: u8,
    context: *const u8,
    n: usize,
    message: *const u8,
    m: usize,
    out: *mut u8,
) -> u8 {
    // Limit this adapter to the public identities and small fixture preimages.
    if index >= 6
        || context.is_null()
        || n == 0
        || n > 256
        || m > 4096
        || (m != 0 && message.is_null())
        || out.is_null()
    {
        return 0;
    }
    let signed = catch_unwind(|| {
        // SAFETY: the caller provides both bounded input ranges.
        let domain = unsafe { slice::from_raw_parts(context, n) };
        // Empty auxiliary input may have a null address.
        let data = if m == 0 {
            &[]
        // Bind a nonempty signing message to the exact caller-provided bytes.
        } else {
            // SAFETY: nonempty auxiliary input is readable for m bytes.
            unsafe { slice::from_raw_parts(message, m) }
        };
        let secret = Secret::from_seed([index + 1; 32]);
        let io = secret.vrf_io(Input::new(domain).ok()?);
        let proof = secret.prove_thin(io, data);
        let mut bytes = [0; 96];
        let mut dst = &mut bytes[..];
        io.output.serialize_compressed(&mut dst).ok()?;
        proof.serialize_compressed(&mut dst).ok()?;
        dst.is_empty().then_some(bytes)
    });
    // Publication requires a complete signature and successful serialization.
    let Ok(Some(bytes)) = signed else { return 0 };
    // SAFETY: the caller provides a separate complete output buffer.
    unsafe { out.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    1
}

/// Sign a BEEFY message and return a possession proof under the public fixture key.
///
/// # Safety
/// The caller supplies 41 readable input bytes and 224 separate writable output bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rx_public_beefy(index: u8, message: *const u8, out: *mut u8) -> u8 {
    // Limit this signing adapter to the six public Tiny positions.
    if index >= 6 || message.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller provides the fixed-width protocol preimage.
    let data = unsafe { slice::from_raw_parts(message, 41) };
    // Only the BEEFY domain is supported by this fixture.
    if !data.starts_with(b"jam_beefy") {
        return 0;
    }
    let signed = catch_unwind(|| {
        let seed = [b"ragnarox-public-beefy-test-".as_slice(), &[index, 0]].concat();
        let secret = SecretKey::<TinyBLS381>::from_seed(&seed);
        let mut pair = Keypair {
            public: secret.to_public(),
            secret,
        };
        let msg = Message::new(b"jam_beefy", &data[9..]);
        let sig =
            NuggetBLS::<TinyBLS381, <TinyBLS381 as w3f_bls::EngineBLS>::SignatureGroup>::sign(
                &mut pair, &msg,
            )
            .to_bytes();
        let proof = ProofOfPossessionGenerator::<
            TinyBLS381,
            Sha256,
            DoubleNuggetPublicKey<TinyBLS381>,
            NuggetBLSnCPPoP<TinyBLS381>,
        >::generate_pok(&mut pair)
        .to_bytes();
        let mut bytes = [0; 224];
        bytes[..112].copy_from_slice(&sig);
        bytes[112..].copy_from_slice(&proof);
        bytes
    });
    // Do not publish partial output on upstream failure.
    let Ok(bytes) = signed else { return 0 };
    // SAFETY: the caller supplies the complete writable output extent.
    unsafe { out.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    1
}
