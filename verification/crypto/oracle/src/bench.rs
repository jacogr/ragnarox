// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw single-signature comparison. Each arm constructs its key from the same bytes.
use ed25519_zebra::{Signature, VerificationKey};
use std::{
    env,
    ffi::{c_char, CStr},
    fs,
    hint::black_box,
    time::Instant,
};

extern "C" {
    fn openssl_version() -> *const c_char;
    fn openssl_flags() -> *const c_char;
    fn rx_ed25519(k: *const u8, kl: u64, s: *const u8, sl: u64, m: *const u8, ml: u64) -> bool;
    fn openssl_verify(k: *const u8, s: *const u8, m: *const u8, len: usize) -> i32;
}

struct Row<'a> {
    key: &'a [u8; 32],
    sig: &'a [u8; 64],
    msg: &'a [u8],
}

// Borrow the three raw slices from each authenticated length-framed record.
fn parse(mut bytes: &[u8]) -> Vec<Row<'_>> {
    let mut rows = Vec::new();
    // Consume the full stream so a partial trailing record cannot pass unnoticed.
    while !bytes.is_empty() {
        let (header, rest) = bytes.split_at(100);
        let len = u32::from_le_bytes(header[96..].try_into().unwrap()) as usize;
        let (msg, tail) = rest.split_at(len);
        rows.push(Row {
            key: header[..32].try_into().unwrap(),
            sig: header[32..96].try_into().unwrap(),
            msg,
        });
        bytes = tail;
    }
    assert!(!rows.is_empty());
    rows
}

// Use the public byte-slice entry point with no predecoded state.
fn native(row: &Row) -> bool {
    // All slices remain live for the call, including an empty RFC message.
    unsafe {
        rx_ed25519(
            row.key.as_ptr(),
            32,
            row.sig.as_ptr(),
            64,
            row.msg.as_ptr(),
            row.msg.len() as u64,
        )
    }
}

// Include raw EVP key construction and context setup in each call.
fn openssl(row: &Row) -> bool {
    // The C wrapper requires the exact widths enforced by Row.
    unsafe {
        openssl_verify(
            row.key.as_ptr(),
            row.sig.as_ptr(),
            row.msg.as_ptr(),
            row.msg.len(),
        ) == 1
    }
}

// Charge both signature parsing and verification key preparation to Zebra.
fn zebra(row: &Row) -> bool {
    VerificationKey::try_from(row.key.as_slice())
        .unwrap()
        .verify(&Signature::from_slice(row.sig).unwrap(), row.msg)
        .is_ok()
}

const ARMS: [fn(&Row) -> bool; 3] = [native, openssl, zebra];
const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
    [1, 0, 2],
    [0, 2, 1],
];

// Validate the whole corpus before comparing independent single-signature calls.
fn main() {
    // OpenSSL returns static, NUL-terminated library metadata.
    unsafe {
        println!("{}", CStr::from_ptr(openssl_version()).to_string_lossy());
        println!("{}", CStr::from_ptr(openssl_flags()).to_string_lossy());
    }
    let names: Vec<_> = env::args().skip(1).collect();
    assert!(!names.is_empty());
    let inputs: Vec<_> = names
        .iter()
        .map(|name| fs::read(format!("{name}.dat")).unwrap())
        .collect();
    let groups: Vec<_> = inputs.iter().map(|bytes| parse(bytes)).collect();
    // Reject any disagreement or shared rejection before starting any timer.
    for (name, rows) in names.iter().zip(&groups) {
        // Check every occurrence, even if its key or message repeats.
        for (index, row) in rows.iter().enumerate() {
            // Require acceptance by every implementation before admitting the row.
            for (arm, verify) in ARMS.iter().enumerate() {
                assert!(verify(row), "{name} row {index} rejected by arm {arm}");
            }
        }
    }

    // Repeat small groups in full so each input gets equal weight.
    for (name, rows) in names.iter().zip(&groups) {
        let calls = 360usize.div_ceil(rows.len()) * rows.len();
        // One warmup followed by two cycles through all six orders.
        for round in 0..=12 {
            let mut nanos = [0; 3];
            let order = ORDERS[round % ORDERS.len()];
            // Rotate the measured position of each arm to balance order effects.
            for arm in order {
                let verify = ARMS[arm];
                let mut accepted = 0;
                let start = Instant::now();
                // Time whole corpus passes and keep each verdict observable.
                for row in rows.iter().cycle().take(calls) {
                    accepted += black_box(verify(black_box(row))) as usize;
                }
                nanos[arm] = start.elapsed().as_nanos();
                assert_eq!(accepted, calls, "{name} round {round} arm {arm}");
            }
            // Exclude the warmup from both the artifact and the summary statistics.
            if round != 0 {
                println!(
                    "{name},{},{round},{calls},{}{}{},{},{},{}",
                    rows.len(),
                    order[0],
                    order[1],
                    order[2],
                    nanos[0],
                    nanos[1],
                    nanos[2]
                );
            }
        }
    }
}
