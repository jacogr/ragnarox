// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
// Frozen observations derived from Ragnarök contributors' PVMFUZ01 frames.
// See ../../README.md for the source revision, hashes and field mapping.

use super::{Runner, Snapshot};

pub(super) struct Frozen {
    wire: &'static [u8],
    cause: (u64, u64),
    gas: u64,
    pub(super) pc: Option<u32>,
    register: Option<(usize, u64)>,
    byte: Option<(usize, u8)>,
}

impl Frozen {
    // Reconstruct complete expected images from the sparse observed changes.
    pub(super) fn check(&self, s: &Snapshot, mut regs: [u64; 13], initial: &[u8; 8192]) {
        assert_eq!(s.words[4], self.gas, "gas {:?}", self.wire);
        // All other registers must retain their initial values.
        if let Some((index, value)) = self.register {
            regs[index] = value;
        }
        assert_eq!(s.words[5..], regs, "registers {:?}", self.wire);
        let mut bytes = *initial;
        // Only the mapped-store address profile changes memory.
        if let Some((index, value)) = self.byte {
            bytes[index] = value;
        }
        assert!(bytes == s.memory, "memory {:?}", self.wire);
    }
}

// Exercise the five published programs with both original register profiles.
pub(super) fn run(runner: &mut Runner) {
    let mut minimal = [0; 13];
    minimal[0] = 0xffff0000;
    let mapped = [
        0xffff0000,
        0x11000,
        0x10000,
        0x10fff,
        0x11ffc,
        1,
        u64::MAX,
        0x80000000,
        63,
        32,
        0x12345678,
        0x10001,
        0,
    ];
    // Profile zero traps on a protected store. Profile one reaches the next trap.
    for (regs, store_pc, byte) in [(minimal, 1, None), (mapped, 5, Some((163, 32)))] {
        let cases = [
            Frozen {
                wire: &[
                    0, 0, 14, 1, 30, 4, 154, 164, 174, 8, 248, 149, 142, 165, 110, 134, 0, 3, 40,
                ],
                cause: (4, 0x08aea000),
                gas: 485,
                pc: Some(1),
                register: None,
                byte: None,
            },
            Frozen {
                wire: &[0, 0, 4, 1, 50, 0, 0, 11],
                cause: (1, 0),
                gas: 488,
                pc: None,
                register: None,
                byte: None,
            },
            Frozen {
                wire: &[0, 0, 5, 1, 80, 0, 255, 0, 19],
                cause: (3, 0),
                gas: 0,
                pc: Some(1),
                register: Some((0, 0)),
                byte: None,
            },
            Frozen {
                wire: &[0, 0, 6, 1, 120, 41, 163, 0, 0, 35],
                cause: (2, 0),
                gas: 485,
                pc: Some(store_pc),
                register: None,
                byte,
            },
            Frozen {
                wire: &[0, 0, 5, 1, 199, 0, 9, 0, 19],
                cause: (2, 0),
                gas: 507,
                pc: Some(4),
                register: Some((9, 0xffffffffffff0000)),
                byte: None,
            },
        ];
        // Each record ends at the first public interrupt, even for an unmapped page.
        for case in cases {
            runner.execute(case.wire, regs, 512, &[case.cause], None, Some(&case));
        }
    }
    println!("10 frozen JamV1 executions matched");
    // All paper terminators qualify locally. JamV1 requires a defined successor
    // for a final fallthrough or conditional, including unreachable code.
    for op in [
        0, 1, 40, 50, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 170, 171, 172, 173, 174, 175, 180,
    ] {
        let reference = matches!(op, 0 | 40 | 50 | 80 | 180);
        // A load reaches the final instruction and a leading trap hides it.
        for first in [51, 0] {
            // Cover empty, short and maximum operand tails with zero mask padding.
            for tail in [0usize, 1, 24] {
                let len = 4 + tail;
                let mut wire = vec![0, 0, len as u8, first, 7, 7, op];
                wire.resize(3 + len, 0);
                wire.push(9);
                wire.resize(3 + len + len.div_ceil(8), 0);
                runner.admission(&wire, true, reference);
            }
        }
    }
    println!("132 final terminator checks (102 expected GP-PVM-004 differences)");
}
