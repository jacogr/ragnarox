// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Appended only to the staged examples. One checked invocation per program.
#[derive(Default)]
struct Census {
    // Each marked PC has its original opcode, registers and block boundary.
    rows: Vec<[u64; 7]>,
    // Indexed by byte PC, including unmarked gaps. Count incoming sequential edges.
    counts: Vec<[u64; 3]>,
    next: Option<u64>,
    previous_slot: Option<u64>,
    debits: u64,
    retries: u64,
}

thread_local! {
    static TRACE: std::cell::RefCell<Census> = Default::default();
}

// Inventory unreachable instructions as well as executed ones.
#[no_mangle]
pub extern "C" fn census_op(pc: u64, next: u64, op: u64, a: u64, b: u64, d: u64, end: u64) {
    TRACE.with_borrow_mut(|t| {
        assert_eq!(t.counts.len(), pc as usize);
        t.rows.push([pc, next, op, a, b, d, end]);
        t.counts.resize(next as usize, [0; 3]);
        t.counts[pc as usize][2] = next;
    });
}

// A transfer to a debit cannot be an adjacent pair even at a fallthrough.
#[no_mangle]
pub extern "C" fn census_hit(pc: u64, debit: u64, slot: u64) {
    TRACE.with_borrow_mut(|t| {
        // Lazy binding enters the same slot twice. Real back edges always
        // pass through a distinct debit slot, even in a one-instruction loop.
        if t.previous_slot.replace(slot) == Some(slot) {
            t.retries += 1;
        } else if debit != 0 {
            // A charge separates blocks regardless of the following byte PC.
            t.debits += 1;
            t.next = None;
        } else {
            // Record one operation per logical instruction in the checked trace.
            let count = &mut t.counts[pc as usize];
            count[0] += 1;
            count[1] += u64::from(t.next == Some(pc));
            t.next = Some(count[2]);
        }
    });
}

// Emit only after the driver checks registers, memory and host effects.
fn census_finish(name: &str, wire: &[u8]) {
    use std::io::Write;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let t = TRACE.take();
    write!(out, "case {name} {} {} ", t.debits, t.retries).unwrap();
    // Preserve the full input identity for the code and mask digest.
    for byte in wire {
        write!(out, "{byte:02x}").unwrap();
    }
    writeln!(out).unwrap();
    // Keep counters in guest order regardless of block publication order.
    for [pc, next, op, a, b, d, end] in t.rows {
        let [hits, edges, _] = t.counts[pc as usize];
        writeln!(out, "{pc} {next} {op} {a} {b} {d} {end} {hits} {edges}").unwrap();
    }
    out.flush().unwrap();
}
