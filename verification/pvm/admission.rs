// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Only linked into the single-threaded diagnostic driver. Buffer all
// observations until the checked call has finished.
use std::cell::Cell;
use std::time::Instant;

#[derive(Clone, Copy)]
struct Stamp {
    at: Instant,
    faults: i64,
    bytes: u64,
}

thread_local! {
    static MARKS: Cell<[Option<Stamp>; 6]> = const { Cell::new([None; 6]) };
}

// Capture process faults alongside monotonic time, including the first
// write to the offset map during lazy block publication.
#[no_mangle]
pub extern "C" fn admission_mark(index: u32, bytes: u64) {
    let mut usage = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage writes the complete structure on success.
    let faults = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()), 0);
        usage.assume_init().ru_minflt as i64
    };
    let stamp = Stamp {
        at: Instant::now(),
        faults,
        bytes,
    };
    MARKS.with(|marks| {
        let mut row = marks.get();
        assert!(row[index as usize].replace(stamp).is_none());
        marks.set(row);
    });
}

// A retained call and the module API have no separate offset-map interval.
pub fn report(index: usize, mapped: bool) {
    let row = MARKS.with(|marks| marks.replace([None; 6]));
    let delta = |a: usize, b: usize| {
        let (start, end) = (row[a].unwrap(), row[b].unwrap());
        (
            end.at.duration_since(start.at).as_nanos(),
            end.faults - start.faults,
        )
    };
    assert_eq!(row[3].is_some(), mapped);
    assert_eq!(row[4].is_some(), mapped);
    // Only the first block publication of each bridge admission clears the map.
    let (map, faults, bytes) = if mapped {
        let (ns, faults) = delta(3, 4);
        (ns, faults, row[3].unwrap().bytes)
    } else {
        (0, 0, 0)
    };
    let (admit, af) = delta(0, 1);
    let (setup, sf) = delta(1, 2);
    let (execute, ef) = delta(2, 5);
    eprintln!("{index},{admit},{af},{setup},{sf},{execute},{ef},{map},{faults},{bytes}");
}
