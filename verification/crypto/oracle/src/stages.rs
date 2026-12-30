// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Separate full Assurances diagnostics. No stage is part of the primary trial.
mod records;

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use ed25519_zebra::{Signature, VerificationKey};
use sha2::{Digest, Sha512};
use std::{fs, hint::black_box as bb, time::Instant};
type P = [u64; 20];
type B = [u8; 32];
type D = [u8; 64];
extern "C" {
    fn decode(o: *mut P, k: *const u8) -> bool;
    fn hashparts(o: *mut D, k: *const u8, s: *const u8, m: *const u8, n: usize);
    fn reducewide(o: *mut B, d: *const D);
    fn joint(o: *mut P, a: *const P, s: *const B, h: *const B);
    fn finish(o: *const P, r: *const P) -> bool;
    fn rx_ed25519(k: *const u8, kl: u64, s: *const u8, sl: u64, m: *const u8, ml: u64) -> bool;
    #[link_name = "scalar.canonical"]
    fn canonical(s: *const B) -> bool;
}
struct Row<'a> {
    k: &'a B,
    sig: &'a D,
    m: &'a [u8],
    sigz: Signature,
    s: Scalar,
    h: Scalar,
    a: EdwardsPoint,
    r: EdwardsPoint,
    sum: EdwardsPoint,
    na: P,
    nr: P,
    nsum: P,
    d: D,
}

// Use the same negative-point convention for the key and R.
fn dec(b: &B) -> P {
    let mut p = [0; 20];
    assert!(unsafe { decode(&mut p, b.as_ptr()) });
    p
}

// Hash the original wire encodings into a fresh digest.
fn digest(k: &B, sig: &D, m: &[u8]) -> D {
    let mut d = [0; 64];
    unsafe { hashparts(&mut d, k.as_ptr(), sig.as_ptr(), m.as_ptr(), m.len()) };
    d
}

// Use the verifier’s wide reduction on a validated digest.
fn red(d: &D) -> B {
    let mut h = [0; 32];
    unsafe { reducewide(&mut h, d) };
    h
}

// Build odd multiples on every call, including table setup.
fn mul(a: &P, s: &B, h: &B) -> P {
    let mut p = [0; 20];
    unsafe { joint(&mut p, a, s, h) };
    p
}

// Compare complete verification in this diagnostic process to account for residual cost.
fn raw(k: &B, sig: &D, m: &[u8]) -> bool {
    unsafe { rx_ed25519(k.as_ptr(), 32, sig.as_ptr(), 64, m.as_ptr(), m.len() as u64) }
}

// Verify stage inputs and outputs before collecting matched stage samples.
fn main() {
    let data = fs::read("assurances-full.dat").unwrap();
    let mut rows = Vec::new();
    // Prepare all intermediate values outside the timed regions.
    for row in records::parse(&data) {
        let (k, sig, m) = (row.key, row.sig, row.msg);
        let sigz = Signature::from_slice(sig).unwrap();
        let vk = VerificationKey::try_from(k.as_slice()).unwrap();
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(*sigz.s_bytes())).unwrap();
        let a = -CompressedEdwardsY(*k).decompress().unwrap();
        let r = CompressedEdwardsY(*sigz.r_bytes()).decompress().unwrap();
        let d = digest(k, sig, m);
        let zd: D = Sha512::new()
            .chain_update(sigz.r_bytes())
            .chain_update(k)
            .chain_update(m)
            .finalize()
            .into();
        assert_eq!(d, zd);
        let h = Scalar::from_bytes_mod_order_wide(&d);
        assert_eq!(red(&d), h.to_bytes());
        let sum = EdwardsPoint::vartime_double_scalar_mul_basepoint(&h, &a, &s);
        let na = dec(k);
        let nr = dec(sigz.r_bytes());
        let nsum = mul(&na, s.as_bytes(), h.as_bytes());
        assert!((r - sum).mul_by_cofactor().is_identity() && unsafe { finish(&nsum, &nr) });
        assert!(unsafe { canonical(sigz.s_bytes()) });
        assert!(raw(k, sig, m) && vk.verify(&sigz, m).is_ok());
        rows.push(Row {
            k,
            sig,
            m,
            sigz,
            s,
            h,
            a,
            r,
            sum,
            na,
            nr,
            nsum,
            d,
        });
    }
    let calls = rows.len();
    assert_eq!(calls, 3069);
    // Let non-native hosts exercise validation without collecting timings.
    if std::env::args().nth(1).as_deref() == Some("check") {
        return;
    }
    // Alternate which implementation runs first. Exclude one warmup per stage.
    macro_rules! timepair {
        ($label:literal,$i:ident,$v:ident,$left:expr,$right:expr) => {{
            let mut times = [0u128; 2];
            // Reverse the pair in each successive round.
            for arm in [$i % 2, 1 - $i % 2] {
                let start = Instant::now();
                // Each implementation consumes all records in the same order.
                if arm == 0 {
                    // Keep intermediate values observable.
                    for x in &rows {
                        let $v = bb(x);
                        bb($left);
                    }
                // Evaluate the matching unmodified library operation on the same row.
                } else {
                    // Keep intermediate values observable.
                    for x in &rows {
                        let $v = bb(x);
                        bb($right);
                    }
                }
                times[arm] = start.elapsed().as_nanos();
            }
            // Output only complete measured pairs.
            if $i != 0 {
                println!("{},{},{},{},{}", $label, $i, calls, times[0], times[1]);
            }
        }};
    }
    // Keep the diagnostic phase separate from the four-way measurements.
    for i in 0..13 {
        timepair!(
            "raw",
            i,
            v,
            raw(v.k, v.sig, v.m),
            VerificationKey::try_from(v.k.as_slice())
                .unwrap()
                .verify(&Signature::from_slice(v.sig).unwrap(), v.m)
                .is_ok()
        );
        timepair!(
            "key",
            i,
            v,
            dec(v.k),
            VerificationKey::try_from(v.k.as_slice()).unwrap()
        );
        timepair!(
            "R",
            i,
            v,
            dec(v.sigz.r_bytes()),
            CompressedEdwardsY(*v.sigz.r_bytes()).decompress().unwrap()
        );
        timepair!(
            "hash",
            i,
            v,
            digest(v.k, v.sig, v.m),
            Sha512::new()
                .chain_update(v.sigz.r_bytes())
                .chain_update(v.k)
                .chain_update(v.m)
                .finalize()
        );
        timepair!(
            "reduce",
            i,
            v,
            red(&v.d),
            Scalar::from_bytes_mod_order_wide(&v.d)
        );
        timepair!(
            "S",
            i,
            v,
            unsafe { canonical(v.sigz.s_bytes()) },
            Scalar::from_canonical_bytes(*v.sigz.s_bytes())
        );
        timepair!(
            "joint",
            i,
            v,
            mul(&v.na, v.s.as_bytes(), v.h.as_bytes()),
            EdwardsPoint::vartime_double_scalar_mul_basepoint(&v.h, &v.a, &v.s)
        );
        timepair!(
            "finish",
            i,
            v,
            unsafe { finish(&v.nsum, &v.nr) },
            (v.r - v.sum).mul_by_cofactor().is_identity()
        );
    }
}
