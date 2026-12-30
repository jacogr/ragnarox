// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare two private shared objects and one instance of each reference.
mod records;

use ed25519_zebra::{Signature, VerificationKey};
use records::{parse, Row};
use std::{
    env,
    ffi::{c_char, CStr, CString},
    fs,
    hint::black_box,
    time::Instant,
};

type Verify = unsafe extern "C" fn(*const u8, u64, *const u8, u64, *const u8, u64) -> bool;

extern "C" {
    fn openssl_version() -> *const c_char;
    fn openssl_flags() -> *const c_char;
    fn openssl_verify(k: *const u8, s: *const u8, m: *const u8, len: usize) -> i32;
}

// Load by handle, confirm the provider and retain both mappings until process exit.
fn load(path: &str) -> Verify {
    let file = CString::new(path).unwrap();
    // Each private library exports only the fixed byte-slice verification ABI.
    unsafe {
        let handle = libc::dlopen(file.as_ptr(), libc::RTLD_LOCAL | libc::RTLD_NOW);
        assert!(!handle.is_null(), "cannot load {path}");
        let entry = libc::dlsym(handle, c"rx_ed25519".as_ptr());
        assert!(!entry.is_null());
        let mut info: libc::Dl_info = std::mem::zeroed();
        assert_ne!(libc::dladdr(entry, &mut info), 0);
        assert!(!info.dli_fname.is_null());
        let provider = CStr::from_ptr(info.dli_fname).to_str().unwrap();
        assert_eq!(
            fs::canonicalize(provider).unwrap(),
            fs::canonicalize(path).unwrap()
        );
        println!("loaded,{path},{}", entry as usize - info.dli_fbase as usize);
        std::mem::transmute::<*mut libc::c_void, Verify>(entry)
    }
}

// Both native choices share one call site and the same borrowed input widths.
fn native(verify: Verify, row: &Row) -> bool {
    // All slices remain valid for the duration of this synchronous call.
    unsafe {
        verify(
            row.key.as_ptr(),
            32,
            row.sig.as_ptr(),
            64,
            row.msg.as_ptr(),
            row.msg.len() as u64,
        )
    }
}

// Include fresh EVP key creation and context initialization on every call.
fn openssl(row: &Row) -> bool {
    // The parser enforces both fixed widths before this call.
    unsafe {
        openssl_verify(
            row.key.as_ptr(),
            row.sig.as_ptr(),
            row.msg.as_ptr(),
            row.msg.len(),
        ) == 1
    }
}

// Use the normal locked Zebra entry point with raw key and signature preparation.
fn zebra(row: &Row) -> bool {
    VerificationKey::try_from(row.key.as_slice())
        .unwrap()
        .verify(&Signature::from_slice(row.sig).unwrap(), row.msg)
        .is_ok()
}

// Traverse only whole passes and keep every verdict observable.
fn pass(rows: &[Row], calls: usize, verify: impl Fn(&Row) -> bool) -> usize {
    let mut accepted = 0;
    // Do identical work for each occurrence, including repeated messages.
    for row in rows.iter().cycle().take(calls) {
        accepted += black_box(verify(black_box(row))) as usize;
    }
    accepted
}

// Read the validated order and inputs before starting any timers.
fn main() {
    let mut args = env::args().skip(1);
    let load_order = args.next().unwrap();
    let schedule = args.next().unwrap();
    let names: Vec<_> = args.collect();
    assert!(!names.is_empty());
    // Alternate mapping order independently of the order of timed calls.
    let natives = match load_order.as_str() {
        "SV" => [load("./scalar.so"), load("./vector.so")],
        "VS" => {
            let v = load("./vector.so");
            [load("./scalar.so"), v]
        }
        _ => panic!("invalid load order"),
    };
    assert_ne!(natives[0] as usize, natives[1] as usize);
    // OpenSSL owns these static metadata strings.
    unsafe {
        println!("{}", CStr::from_ptr(openssl_version()).to_string_lossy());
        println!("{}", CStr::from_ptr(openssl_flags()).to_string_lossy());
    }
    let inputs: Vec<_> = names
        .iter()
        .map(|name| fs::read(format!("{name}.dat")).unwrap())
        .collect();
    let groups: Vec<_> = inputs.iter().map(|bytes| parse(bytes)).collect();
    // Check every row on all four paths before the first warmup.
    for rows in &groups {
        // Both independently resolved entry points must accept each record.
        for row in rows {
            assert!(native(natives[0], row) && native(natives[1], row));
            assert!(openssl(row) && zebra(row));
        }
    }
    // A correctness-only mode allows a local smoke test without timings.
    if schedule == "check" {
        return;
    }
    // Warm up each workload once and exclude that pass from reported rounds.
    for (name, rows) in names.iter().zip(&groups) {
        let calls = 360usize.div_ceil(rows.len()) * rows.len();
        // One block contains four counterbalanced orders.
        for (round, order) in std::iter::once("SVOZ")
            .chain(schedule.split(','))
            .enumerate()
        {
            let mut nanos = [0u128; 4];
            // Select an implementation once per complete pass series.
            for arm in order.bytes() {
                let index = b"SVOZ".iter().position(|&x| x == arm).unwrap();
                let start = Instant::now();
                // Each implementation receives the very same raw slices.
                let accepted = match index {
                    0 | 1 => pass(rows, calls, |row| native(natives[index], row)),
                    2 => pass(rows, calls, openssl),
                    _ => pass(rows, calls, zebra),
                };
                nanos[index] = start.elapsed().as_nanos();
                assert_eq!(accepted, calls);
            }
            // Write elapsed times only after all timers stop.
            if round != 0 {
                println!(
                    "{name},{},{round},{calls},{order},{},{},{},{}",
                    rows.len(),
                    nanos[0],
                    nanos[1],
                    nanos[2],
                    nanos[3]
                );
            }
        }
    }
}
