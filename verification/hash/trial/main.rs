// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate all three arms before the first timed pass.
use std::{
    hint::black_box,
    io::{self, Read},
    time::Instant,
};

type Hash = unsafe extern "C" fn(*const u8, u64, *mut u8);

extern "C" {
    fn rx_blake2b(data: *const u8, len: u64, out: *mut u8);
    fn rx_fixed(data: *const u8, len: u64, out: *mut u8);
    fn rx_lanes(data: *const u8, len: u64, out: *mut u8);
}

// Borrow the whole message and consume exactly 32 output bytes.
#[inline(always)]
fn digest(hash: Hash, input: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    // Both spans remain valid and disjoint throughout the synchronous call.
    unsafe { hash(input.as_ptr(), input.len() as u64, out.as_mut_ptr()) };
    out
}

// Inline each call site so arm selection stays outside the timed loop.
#[inline(always)]
fn measure(hash: Hash, input: &[u8], calls: usize) -> u128 {
    let start = Instant::now();
    // Prevent result reuse and dead-store elimination.
    for _ in 0..calls {
        black_box(digest(hash, black_box(input)));
    }
    start.elapsed().as_nanos()
}

// Read the baseline inventory once and retain each checked buffer for timing.
fn main() {
    let mut args = std::env::args().skip(1);
    let orders = args.next().unwrap();
    let mut stream = io::stdin().lock();
    let mut cases = Vec::new();
    // Each header identifies the byte length and calls per sample.
    for arg in args {
        let (size, count) = arg.split_once(':').unwrap();
        let size: usize = size.parse().unwrap();
        let calls: usize = count.parse().unwrap();
        let mut expected = [0; 32];
        let mut bytes = vec![0; size];
        stream.read_exact(&mut expected).unwrap();
        stream.read_exact(&mut bytes).unwrap();
        // Allocate before calculating the aligned address and never resize.
        for offset in 0..=1 {
            let mut storage = vec![0; size + 65];
            let start = storage.as_ptr().align_offset(64) + offset;
            let input = &mut storage[start..start + size];
            input.copy_from_slice(&bytes);
            assert_eq!(input.as_ptr() as usize % 64, offset);
            // An incorrect arm must stop the entire run before timing.
            for hash in [rx_blake2b as Hash, rx_fixed, rx_lanes] {
                assert_eq!(digest(hash, input), expected, "{size}+{offset}");
            }
            cases.push((storage, start, size, offset, calls));
        }
    }
    assert!(!cases.is_empty() && stream.bytes().next().is_none());
    // Correctness-only builds never reach a clock read.
    if orders == "check" {
        return;
    }
    // Warm up each alignment separately and retain every measured round.
    for (storage, start, size, offset, calls) in cases {
        let input = &storage[start..start + size];
        // The baseline schedule supplies all six permutations and their reverse.
        for (round, order) in std::iter::once("012").chain(orders.split(',')).enumerate() {
            let mut ns = [0; 3];
            // Dispatch once per pass to the same loop with a constant callee.
            for arm in order.bytes() {
                let i = (arm - b'0') as usize;
                ns[i] = match i {
                    0 => measure(rx_blake2b, input, calls),
                    1 => measure(rx_fixed, input, calls),
                    2 => measure(rx_lanes, input, calls),
                    _ => panic!("unknown arm"),
                };
            }
            // Round zero is the single unmeasured warmup.
            if round > 0 {
                println!(
                    "{size},{offset},{round},{calls},{order},{},{},{}",
                    ns[0], ns[1], ns[2]
                );
            }
        }
    }
}
