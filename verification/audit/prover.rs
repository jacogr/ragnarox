// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent deterministic fixture generation using public test seeds only.
use ark_vrf::{reexports::ark_serialize::CanonicalSerialize, suites::bandersnatch::*};
use std::io::{self, Read, Write};

// Both validator roles use the same test index convention.
fn validator(index: u32) -> Secret {
    // Preserve the six original Tiny seeds in the Full profile.
    let seed = if index < 6 {
        vec![(index + 1) as u8; 32]
    // Repeated LE32 retains distinct Full indices beyond 255.
    } else {
        (index + 1).to_le_bytes().repeat(8)
    };
    Secret::from_seed(seed.try_into().unwrap())
}

// Return either the ordered keys or a checked proof and output hash.
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let n: u32 = args[1].parse().unwrap();
    let mut result = Vec::new();
    // Two arguments request keys without producing any signatures.
    if args.len() == 2 {
        // Keep validator ordering unchanged across both fixtures.
        for i in 0..n {
            validator(i)
                .public()
                .serialize_compressed(&mut result)
                .unwrap();
        }
    // Split the caller's bytes at the explicit context boundary.
    } else {
        let mut bytes = vec![];
        io::stdin().read_to_end(&mut bytes).unwrap();
        let (context, msg) = bytes.split_at(args[2].parse().unwrap());
        let sk = validator(n);
        let io = sk.vrf_io(Input::new(context).unwrap());
        let proof = sk.prove_thin(io, msg);
        sk.public().verify_thin(io, msg, &proof).unwrap();
        io.output.serialize_compressed(&mut result).unwrap();
        proof.serialize_compressed(&mut result).unwrap();
        result.extend(io.output.hash::<32>());
    }
    io::stdout().write_all(&result).unwrap();
}
