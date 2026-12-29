// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One self-contained oracle result per case. The sample process only decodes
//! this envelope before timing. Program validation belongs to each admission.
use super::*;
use std::io::{Read, Write};

const MAGIC: &[u8] = b"RXGUEST1";
const MAX_FILE: u64 = 256 << 20;

// Derive the entire ordered map from the three aligned, disjoint ABI regions.
pub(super) fn layout(b: &[u64; 8], c: &Call) -> Vec<(u32, u8)> {
    assert!(b[2] <= b[1] && b[5] <= b[4]);
    let mut pages = Vec::new();
    let mut end = 0;
    // The bridge reserves 64 MiB total and addresses guest bytes with u32.
    for (base, size, access) in [(b[0], b[1], 1), (b[3], b[4], 2), (b[6], b[7], 2)] {
        assert_eq!((base | size) % 4096, 0);
        assert!(base >= end && base <= u32::MAX as u64 && size <= 1 << 26);
        end = base + size;
        assert!(end <= 1 << 32);
        assert!(pages.len() as u64 + size / 4096 <= 16384);
        pages.extend((base..end).step_by(4096).map(|a| (a as u32, access)));
    }
    assert!(!pages.is_empty());
    assert_eq!(c.initialized, restore_bytes(c.name) != 0);
    // Only the two initialized calls restore every writable page.
    if c.initialized {
        assert_eq!(b[4] + b[7], restore_bytes(c.name));
    }
    pages
}

// Fixed-width little-endian words precede length-prefixed byte strings.
pub(super) fn save(f: &Fixture) {
    let c = f.call;
    let mut file = fs::File::create(format!("{}.fixture", c.name)).unwrap();
    file.write_all(MAGIC).unwrap();
    // Keep host slots fixed even for modules without imports.
    for word in [u64::from(c.pc.0)]
        .into_iter()
        .chain(c.seed)
        .chain(c.hosts.unwrap_or_default().map(u64::from))
        .chain(f.bounds)
        .chain(f.expected)
    {
        file.write_all(&word.to_le_bytes()).unwrap();
    }
    // Store both admission inputs so neither engine has to construct the other.
    for field in [
        c.name.as_bytes(),
        &c.raw,
        f.wire,
        f.ro,
        f.rw,
        c.rom,
        f.pages,
        f.memory,
        f.expected_events,
    ] {
        file.write_all(&(field.len() as u64).to_le_bytes()).unwrap();
        file.write_all(field).unwrap();
    }
}

// Read only from the bounded file buffer. No allocation uses a declared length.
fn words<const N: usize>(input: &mut &[u8]) -> [u64; N] {
    std::array::from_fn(|_| {
        let mut bytes = [0; 8];
        input.read_exact(&mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    })
}

// Reject truncated fields before any slice can reach the bridge.
fn field<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let [len] = words(input);
    let (data, tail) = input.split_at(len.try_into().unwrap());
    *input = tail;
    data
}

// Load exactly one case without parsing a program, linking, or entering a VM.
pub(super) fn sample(engine: &str, name: &str) {
    let rx = match engine {
        "rx" => true,
        "polkavm" => false,
        _ => panic!("unknown engine"),
    };
    let doom = matches!(name, "doom-init" | "doom-tick");
    let case = CASES
        .iter()
        .find(|&&(family, limit, _)| case_name(family, limit) == name);
    assert!(doom || case.is_some(), "unknown case");
    let mut bytes = Vec::new();
    let file = fs::File::open(format!("{name}.fixture")).unwrap();
    let len = file.metadata().unwrap().len();
    assert!(len <= MAX_FILE);
    file.take(len + 1).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len() as u64, len);
    let mut input = bytes.strip_prefix(MAGIC).unwrap();
    let [pc] = words(&mut input);
    let seed = words(&mut input);
    let ids = words(&mut input).map(|id| u32::try_from(id).unwrap());
    let bounds = words(&mut input);
    let expected = words(&mut input);
    assert_eq!(field(&mut input), name.as_bytes());
    let raw = field(&mut input);
    let wire = field(&mut input);
    let ro = field(&mut input);
    let rw = field(&mut input);
    let rom = field(&mut input);
    let pages = field(&mut input);
    let memory = field(&mut input);
    let expected_events = field(&mut input);
    assert!(input.is_empty() && !raw.is_empty() && !wire.is_empty());
    assert_eq!(ro.len() as u64, bounds[2]);
    assert_eq!(rw.len() as u64, bounds[5]);
    assert_eq!(expected_events.len() as u64, expected[14]);
    assert!(expected_events.len() <= LIMIT && expected[13] <= GAS);
    // Preserve the five import positions and the checked guest answers.
    if let Some(&(_, _, answer)) = case {
        assert!(rom.is_empty() && expected_events.is_empty());
        assert_eq!(ids, [0; 5]);
        assert_eq!(expected[7], answer);
    } else {
        // Host-driven guests must resolve all five imports exactly once.
        let mut sorted = ids;
        sorted.sort();
        assert_eq!(sorted, [0, 1, 2, 3, 4]);
        assert!(!rom.is_empty());
    }
    let c = Call {
        name,
        raw: raw.to_vec().into(),
        rom,
        pc: ProgramCounter(pc.try_into().unwrap()),
        seed,
        hosts: doom.then_some(ids),
        initialized: restore_bytes(name) != 0,
    };
    let layout = layout(&bounds, &c);
    let limit = case.map_or(0, |entry| entry.1);
    assert_eq!(seed, entry_seed(bounds[6] + bounds[7], limit));
    assert_eq!(pages.len(), layout.len() * 4101);
    assert_eq!(memory.len(), layout.len() * 4096);
    // Check every packed header independently of the snapshot contents.
    for (&(addr, perm), record) in layout.iter().zip(pages.chunks_exact(4101)) {
        assert_eq!(record[..4], (addr / 4096).to_le_bytes());
        assert_eq!(record[4], perm);
    }
    let f = Fixture {
        call: &c,
        wire,
        ro,
        rw,
        bounds,
        layout,
        pages,
        memory,
        expected,
        expected_events,
    };
    let mut retained = None;
    let mut events = vec![0; LIMIT];
    // Two full admissions, two warmups, then ten uses of the second instance.
    for index in 0..14 {
        let (cpu, wall, _) = f.invoke(rx, index, index < 2, &mut retained, &mut events);
        // Release the first instance between timers and invalidate the last wire before drop.
        if index == 0 || index == 13 {
            // Ragnaröx owns a borrowed view and PolkaVM owns an instance.
            if rx {
                f.invalidate();
            } else {
                drop(retained.take());
            }
        }
        println!("{engine},{name},{index},{cpu},{wall}");
    }
}
