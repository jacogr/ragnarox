// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Only the separate single-threaded diagnostic links these callbacks.
use std::cell::RefCell;

#[derive(Default)]
struct Counts {
    start: Option<std::time::Instant>,
    ns: u128,
    blocks: u64,
    calls: u64,
    pairs: u64,
    triples: u64,
    loads: u64,
}

thread_local! {
    static COUNTS: RefCell<Counts> = RefCell::default();
}

// Start one interval at entry to lazy block preparation.
#[no_mangle]
pub extern "C" fn pair_begin() {
    COUNTS.with_borrow_mut(|c| {
        // Reject nested preparations or an earlier block that failed to publish.
        assert!(c.start.replace(std::time::Instant::now()).is_none());
    });
}

// Accumulate only completed block publications for this invocation.
#[no_mangle]
pub extern "C" fn pair_publish() {
    COUNTS.with_borrow_mut(|c| {
        c.ns += c.start.take().unwrap().elapsed().as_nanos();
        c.blocks += 1;
    });
}

// Count every outer handler call, including debits and same-slot retries.
#[no_mangle]
pub extern "C" fn pair_dispatch(width: u64) {
    COUNTS.with_borrow_mut(|c| {
        c.calls += 1;
        // Count actual entries independently from the difference between variants.
        c.pairs += u64::from(width == 2);
        c.triples += u64::from(width == 3);
    });
}

// Include the internal load transfer only after its attempt was admitted.
#[no_mangle]
pub extern "C" fn pair_load() {
    COUNTS.with_borrow_mut(|c| c.loads += 1);
}

// Report only after the ordinary register, memory and event checks.
fn report_pair(name: &str, sample: usize) {
    let c = COUNTS.take();
    // An unfinished block would make the accumulated time incomplete.
    assert!(c.start.is_none());
    println!(
        "{name},{sample},{},{},{},{},{},{}",
        c.calls, c.blocks, c.ns, c.pairs, c.triples, c.loads
    );
}
