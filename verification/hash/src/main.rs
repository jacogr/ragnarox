// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Measure one borrowed message at a time after independent digest checks.
use blake2b_simd::Params;
use std::{
    ffi::{c_char, CStr},
    hint::black_box,
    io::{self, Read},
    ptr,
    time::Instant,
};

type Digest = [u8; 32];

extern "C" {
    fn rx_blake2b(data: *const u8, len: u64, out: *mut u8);
    fn sodium_init() -> i32;
    fn sodium_version_string() -> *const c_char;
    fn crypto_generichash_blake2b(
        out: *mut u8,
        outlen: usize,
        input: *const u8,
        len: u64,
        key: *const u8,
        keylen: usize,
    ) -> i32;
}

// Every call borrows the entire input and writes a separate fixed-width digest.
fn ragnarox(input: &[u8]) -> Digest {
    let mut out = [0; 32];
    // Both buffers remain live and disjoint for this synchronous call.
    unsafe { rx_blake2b(input.as_ptr(), input.len() as u64, out.as_mut_ptr()) };
    out
}

// Request the unkeyed 32-byte variant directly from libsodium.
fn sodium(input: &[u8]) -> Digest {
    let mut out = [0; 32];
    // The null key is paired with length zero. The output is writable for 32 bytes.
    let status = unsafe {
        crypto_generichash_blake2b(
            out.as_mut_ptr(),
            out.len(),
            input.as_ptr(),
            input.len() as u64,
            ptr::null(),
            0,
        )
    };
    assert_eq!(status, 0);
    out
}

// Time only repeated complete hashes, with selection and formatting outside.
fn measure(input: &[u8], calls: usize, hash: impl Fn(&[u8]) -> Digest) -> u128 {
    let start = Instant::now();
    // Consume every byte of every result and prevent reuse across calls.
    for _ in 0..calls {
        black_box(hash(black_box(input)));
    }
    start.elapsed().as_nanos()
}

struct Case {
    storage: Vec<u8>,
    start: usize,
    calls: usize,
}

// Decode the Python inventory and check both alignments before starting any timer.
fn main() {
    // Initialize normal runtime dispatch once and read the linked library's static version.
    unsafe {
        assert!(sodium_init() >= 0);
        println!(
            "{}",
            CStr::from_ptr(sodium_version_string()).to_str().unwrap()
        );
    }
    let mut params = Params::new();
    params.hash_length(32);
    let simd = |input: &[u8]| -> Digest { params.hash(input).as_bytes().try_into().unwrap() };
    let mut stream = io::stdin().lock();
    let mut cases = Vec::new();
    // Each header gives a byte count and an equal number of calls per arm.
    for arg in std::env::args().skip(1) {
        let (size, count) = arg.split_once(':').unwrap();
        let size: usize = size.parse().unwrap();
        let calls: usize = count.parse().unwrap();
        let mut expected = [0; 32];
        let mut bytes = vec![0; size];
        stream.read_exact(&mut expected).unwrap();
        stream.read_exact(&mut bytes).unwrap();
        // Keep identical data at a 64-byte boundary and one byte beyond it.
        for offset in 0..=1 {
            let mut storage = vec![0; size + 65];
            let start = storage.as_ptr().align_offset(64) + offset;
            storage.truncate(start + size);
            let input = &mut storage[start..];
            input.copy_from_slice(&bytes);
            assert_eq!(input.as_ptr() as usize % 64, offset);
            assert_eq!(ragnarox(input), expected);
            assert_eq!(simd(input), expected);
            assert_eq!(sodium(input), expected);
            cases.push(Case {
                storage,
                start,
                calls,
            });
        }
    }
    assert!(!cases.is_empty() && stream.bytes().next().is_none());
    // Each block covers all six orders with each arm in each position twice.
    for case in cases {
        let input = &case.storage[case.start..];
        let offset = input.as_ptr() as usize % 64;
        let orders = ["012", "120", "201", "210", "102", "021"];
        // Exclude the first full warmup and reverse the second measured block.
        for (round, order) in std::iter::once("012")
            .chain(orders)
            .chain(orders.into_iter().rev())
            .enumerate()
        {
            let mut ns = [0; 3];
            // Choose the complete implementation once per timed pass.
            for arm in order.bytes() {
                let index = (arm - b'0') as usize;
                ns[index] = match index {
                    0 => measure(input, case.calls, ragnarox),
                    1 => measure(input, case.calls, simd),
                    _ => measure(input, case.calls, sodium),
                };
            }
            // Emit only complete measured rounds.
            if round > 0 {
                println!(
                    "{},{offset},{round},{},{order},{},{},{}",
                    input.len(),
                    case.calls,
                    ns[0],
                    ns[1],
                    ns[2]
                );
            }
        }
    }
}
