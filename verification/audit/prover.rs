// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent deterministic fixture generation using public test seeds only.
use ark_vrf::{
    CanonicalDeserializeExact, reexports::ark_serialize::CanonicalSerialize,
    suites::bandersnatch::*,
};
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

// Generate a batch for a single ordered public test ring and submission seed.
fn tickets(n: usize, bytes: &[u8]) -> Vec<u8> {
    let (params, rest) = bytes.split_at(590320);
    let (seed, requests) = rest.split_at(32);
    assert!(matches!(n, 6 | 1023));
    assert_eq!(requests.len() % 3, 0);
    let pcs = PcsParams::deserialize_uncompressed_exact(params).unwrap();
    let setup = RingSetup::from_pcs_params(n, pcs).unwrap();
    let keys: Vec<_> = (0..n).map(|i| validator(i as u32).public()).collect();
    let (pk, vk) = setup.keys(&keys).unwrap();
    let context = setup.ring_context();
    let mut result = Vec::new();
    vk.commitment().serialize_compressed(&mut result).unwrap();
    let verifier = context.ring_verifier(vk);
    // Each request identifies one public test validator and its attempt.
    for row in requests.chunks_exact(3) {
        let index = u16::from_le_bytes([row[0], row[1]]) as usize;
        assert!(index < n);
        let sk = validator(index as u32);
        let domain = [b"jam_ticket_seal".as_slice(), seed, &row[2..]].concat();
        let io = sk.vrf_io(Input::new(&domain).unwrap());
        let prover = context.ring_prover(pk.clone(), index);
        let proof = sk.prove_ring(io, [], &prover);
        proof.verify(io, [], &verifier).unwrap();
        result.push(row[2]);
        io.output.serialize_compressed(&mut result).unwrap();
        proof.serialize_compressed(&mut result).unwrap();
        result.extend(io.output.hash::<32>());
    }
    result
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
    // Ring proofs use the same test identities as Thin seals.
    } else if args[2] == "ring" {
        let mut bytes = vec![];
        io::stdin().read_to_end(&mut bytes).unwrap();
        result = tickets(n as usize, &bytes);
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
