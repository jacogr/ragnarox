// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
// Guest ABI and event framing adapted from Ragnarök tests/performance,
// Copyright (c) 2026 Ragnarök contributors, MIT OR Apache-2.0.

//! Both interpreters receive the same guest entry, ABI and initial page images.
use polkavm::{
    BackendKind, CacheModel, Config, CostModelKind, Engine, GasMeteringKind, InterruptKind, Module,
    ModuleConfig, ProgramBlob, ProgramCounter, ProgramParts, RawInstance, Reg,
};
use polkavm_common::{program::InstructionSetKind, utils::ArcBytes};
use std::{fs, time::Instant};

#[path = "guests/fixture.rs"]
mod fixture;

const GAS: u64 = 1_000_000_000_000;
const LIMIT: usize = 4 * 1024 * 1024;
const IMPORTS: [&str; 5] = [
    "ext_output_audio",
    "ext_output_video",
    "ext_rom_read",
    "ext_rom_size",
    "ext_stdout",
];

extern "C" {
    fn rx_guest_prepare(wire: *const u8, len: u64) -> u64;
    fn rx_guest_run(
        pc: u64,
        gas: u64,
        seed: *const u64,
        bounds: *const u64,
        ro: *const u8,
        rw: *const u8,
        pages: *const u8,
        count: u64,
        hosts: *const u32,
        rom: *const u8,
        rom_len: u64,
        events: *mut u8,
        capacity: u64,
        out: *mut u64,
    ) -> u64;
    fn rx_guest_restored() -> u64;
    fn rx_guest_check(pages: *const u8, count: u64, expected: *const u8) -> u64;
}

struct Call<'a> {
    name: &'a str,
    raw: ArcBytes,
    rom: &'a [u8],
    pc: ProgramCounter,
    seed: [u64; 13],
    hosts: Option<[u32; 5]>,
    initialized: bool,
}

// Reject any ISA or execution backend other than the pinned JamV1 interpreter.
fn module(raw: ArcBytes) -> Module {
    let blob = ProgramBlob::parse(raw).unwrap();
    assert_eq!(blob.isa(), InstructionSetKind::JamV1);
    let mut config = Config::default();
    config.set_backend(Some(BackendKind::Interpreter));
    let engine = Engine::new(&config).unwrap();
    assert_eq!(engine.backend(), BackendKind::Interpreter);
    let mut profile = ModuleConfig::default();
    profile.set_page_size(4096);
    profile.set_gas_metering(Some(GasMeteringKind::Sync));
    profile.set_cost_model(Some(CostModelKind::Full(CacheModel::L2Hit)));
    Module::from_blob(&engine, &profile, blob).unwrap()
}

// Reset the entry ABI while allowing explicit warmup transitions to preserve RAM.
fn enter(vm: &mut RawInstance, c: &Call) {
    // No state from previous host calls may leak into the new entry.
    for (i, &v) in c.seed.iter().enumerate() {
        vm.set_reg(Reg::from_raw(i as u32).unwrap(), v);
    }
    vm.set_next_program_counter(c.pc);
    vm.set_gas(GAS as i64);
}

// Execute a checked guest or the five import DOOM ABI, retaining ordered output.
fn run(vm: &mut RawInstance, c: &Call, mut events: Option<&mut [u8]>) -> [u64; 15] {
    let mut used = 0;
    // The last interrupt must halt within the same bound as the xllc bridge.
    for _ in 0..4096 {
        // Unknown imports, faults, traps and gas exhaustion invalidate the sample.
        match vm.run().unwrap() {
            InterruptKind::Finished => {
                let mut out = [0; 15];
                // Publish the full register file before stopping the clock.
                for (i, v) in out[..13].iter_mut().enumerate() {
                    *v = vm.reg(Reg::from_raw(i as u32).unwrap());
                }
                out[13] = vm.gas().try_into().unwrap();
                out[14] = used as u64;
                return out;
            }
            InterruptKind::Ecalli(id) => {
                let kind = c.hosts.unwrap().iter().position(|&x| x == id).unwrap();
                let addr = u32::try_from(vm.reg(Reg::A0)).unwrap();
                let b = usize::try_from(vm.reg(Reg::A1)).unwrap();
                let n = usize::try_from(vm.reg(Reg::A2)).unwrap();
                // Inputs and outputs use checked guest addresses and immutable WAD ranges.
                match kind {
                    2 => vm
                        .write_memory(addr, &c.rom[b..b.checked_add(n).unwrap()])
                        .unwrap(),
                    3 => vm.set_reg(Reg::A0, c.rom.len() as u64),
                    0 | 1 | 4 => {
                        // Video is BGRX. Each audio frame has two signed 16-bit samples.
                        let len = match kind {
                            0 => b.checked_mul(4).unwrap(),
                            1 => {
                                assert_eq!((b, n), (640, 400));
                                b * n * 4
                            }
                            _ => b,
                        };
                        assert!(len <= 1 << 20);
                        // Both timed engines write directly into a fixed event buffer.
                        if let Some(dst) = events.as_deref_mut() {
                            let payload = used + 5;
                            let end = payload + len;
                            assert!(end <= dst.len());
                            dst[used] = kind as u8;
                            dst[used + 1..payload].copy_from_slice(&(len as u32).to_le_bytes());
                            vm.read_memory_into(addr, &mut dst[payload..end]).unwrap();
                            used = end;
                        } else {
                            // Untimed warmup still checks each guest read without retaining it.
                            vm.read_memory(addr, len as u32).unwrap();
                        }
                        // stdout returns the number of bytes accepted.
                        if kind == 4 {
                            vm.set_reg(Reg::A0, b as u64);
                        }
                    }
                    _ => unreachable!(),
                }
            }
            other => panic!("{}: {other:?}", c.name),
        }
    }
    panic!("host budget exhausted")
}

// Compare the last complete video event with the pinned top-down BGRA TGA.
fn golden(events: &[u8]) {
    let image = fs::read("golden.tga").unwrap();
    assert_eq!(
        &image[..18],
        &[0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 2, 144, 1, 32, 40]
    );
    let mut last = None;
    let mut rest = events;
    // Framing is one kind byte, a little-endian length and the payload.
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[1..5].try_into().unwrap()) as usize;
        // Audio and stdout are still compared as exact bytes for both engines.
        if rest[0] == 1 {
            last = Some(&rest[5..5 + len]);
        }
        rest = &rest[5 + len..];
    }
    let frame = last.unwrap();
    assert_eq!(frame.len(), 640 * 400 * 4);
    // The unused X channel does not contribute to the displayed pixels.
    for (p, q) in frame
        .chunks_exact(4)
        .zip(image[18..18 + frame.len()].chunks_exact(4))
    {
        assert_eq!(&p[..3], &q[..3]);
        assert_eq!(q[3], 255);
    }
}

// Record process CPU alongside monotonic wall time for comparison with micro cases.
fn cpu() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the OS writes to a live, correctly aligned timespec.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

// Keep preparation independent of both measured engines and their retained state.
struct Fixture<'a> {
    call: &'a Call<'a>,
    wire: &'a [u8],
    ro: &'a [u8],
    rw: &'a [u8],
    bounds: [u64; 8],
    layout: Vec<(u32, u8)>,
    pages: &'a [u8],
    memory: &'a [u8],
    expected: [u64; 15],
    expected_events: &'a [u8],
}

// Count only writes of post-initialization snapshots.
fn restore_bytes(name: &str) -> u64 {
    match name {
        "pinky" => 134 * 4096,
        "doom-tick" => 4189 * 4096,
        _ => 0,
    }
}

// Capture independent expected output in a fresh untimed interpreter.
// The retained instance used for measurements has never executed guest code.
fn measure(c: &Call, m: &Module, source: &mut RawInstance, answer: Option<u64>) {
    let blob = ProgramBlob::parse(c.raw.clone()).unwrap();
    let map = m.memory_map();
    assert_eq!(map.aux_data_size(), 0);
    let bounds = [
        u64::from(map.ro_data_address()),
        u64::from(map.ro_data_size()),
        blob.ro_data().len() as u64,
        u64::from(map.rw_data_address()),
        u64::from(map.rw_data_size()),
        blob.rw_data().len() as u64,
        u64::from(map.stack_address_low()),
        u64::from(map.stack_size()),
    ];
    let layout = fixture::layout(&bounds, c);
    let wire = ProgramParts::from_bytes(c.raw.clone())
        .unwrap()
        .code_and_jump_table;
    let mut pages = Vec::new();
    // Page numbers and access precede the complete page, including stack residues.
    for &(addr, perm) in &layout {
        pages.extend((addr / 4096).to_le_bytes());
        pages.push(perm);
        pages.extend(source.read_memory(addr, 4096).unwrap());
    }
    enter(source, c);
    let mut expected_events = vec![0u8; LIMIT];
    let expected = run(source, c, Some(&mut expected_events));
    expected_events.truncate(expected[14] as usize);
    // Check independent results in addition to the complete interpreter snapshot.
    if let Some(value) = answer {
        assert_eq!(expected[7], value);
    }
    // Require the canonical post-warmup frame even if both engines agree.
    if c.name == "doom-tick" {
        golden(&expected_events);
    }
    let mut memory = Vec::new();
    // Snapshot every page outside timing, including untouched data.
    for &(addr, _) in &layout {
        memory.extend(source.read_memory(addr, 4096).unwrap());
    }
    let f = Fixture {
        call: c,
        wire: &wire,
        ro: blob.ro_data(),
        rw: blob.rw_data(),
        bounds,
        layout,
        pages: &pages,
        memory: &memory,
        expected,
        expected_events: &expected_events,
    };
    // Oracle mode stops before either measured invocation.
    if std::env::args().nth(1).as_deref() == Some("prepare") {
        fixture::save(&f);
        return;
    }
    let mut retained = None;
    let mut events = vec![0u8; LIMIT];
    let mut rx_events = vec![0u8; LIMIT];
    // Preserve the instrumented legacy run and its alternating order.
    for sample in 0..13 {
        // The two interpreters retain separate event buffers.
        for rx in [sample % 2 == 0, sample % 2 != 0] {
            let engine = if rx { "rx" } else { "polkavm" };
            let buffer = if rx { &mut rx_events } else { &mut events };
            let (elapsed, wall, restored) =
                f.invoke(rx, sample, sample == 0, &mut retained, buffer);
            // Record cold and reused restoration without changing the CSV schema.
            if sample == 0 || sample == 3 {
                eprintln!(
                    "{engine} {} sample {sample} restored {restored} writable bytes",
                    c.name
                );
            }
            println!("{engine},{},{sample},{elapsed},{wall}", c.name);
        }
    }
    f.invalidate();
}

impl Fixture<'_> {
    // Drop the borrowed wire view before release or a second full admission.
    fn invalidate(&self) {
        // SAFETY: empty input cannot be a valid program and reads no bytes.
        assert_ne!(unsafe { rx_guest_prepare(self.wire.as_ptr(), 0) }, 0);
    }

    // Both drivers time only admission or reset, restoration, execution and outputs.
    fn invoke(
        &self,
        rx: bool,
        sample: usize,
        admit: bool,
        retained: &mut Option<RawInstance>,
        events: &mut [u8],
    ) -> (u64, u128, u64) {
        let c = self.call;
        let (layout, pages, memory) = (&self.layout, self.pages, self.memory);
        let (bounds, wire) = (&self.bounds, self.wire);
        let n = layout.len() as u64;
        let hosts = c.hosts.as_ref().map_or(std::ptr::null(), |h| h.as_ptr());
        assert_eq!(events.len(), LIMIT);
        let mut out = [0u64; 15];
        let mut restored = 0u64;
        let before = cpu();
        let start = Instant::now();
        // Admission and guest reset are part of the full call boundary.
        if rx {
            // SAFETY: immutable wire lives across all invocations. Each aligned ABI
            // array and byte buffer is distinct and sized for the bridge contract.
            unsafe {
                // Reuse the validated program after admission.
                if admit {
                    assert_eq!(rx_guest_prepare(wire.as_ptr(), wire.len() as u64), 0);
                }
                assert_eq!(
                    rx_guest_run(
                        c.pc.0.into(),
                        GAS,
                        c.seed.as_ptr(),
                        bounds.as_ptr(),
                        self.ro.as_ptr(),
                        self.rw.as_ptr(),
                        // Only initialized guests replay snapshots. Null selects module defaults.
                        if c.initialized {
                            pages.as_ptr()
                        } else {
                            std::ptr::null()
                        },
                        n,
                        hosts,
                        c.rom.as_ptr(),
                        c.rom.len() as u64,
                        events.as_mut_ptr(),
                        LIMIT as u64,
                        out.as_mut_ptr()
                    ),
                    0,
                    "{}",
                    c.name
                );
            }
        } else {
            // Use the module API for admission and instance reset.
            // Cold construction already provides the original memory image.
            if admit {
                *retained = Some(module(c.raw.clone()).instantiate().unwrap());
            } else {
                // Reuse keeps prepared code but restores the original memory.
                retained.as_mut().unwrap().reset_memory().unwrap();
            }
            let vm = retained.as_mut().unwrap();
            // Only the two post-initialization calls override default writable data.
            if c.initialized {
                // Do not impose an extra memory copy on ordinary PolkaVM calls.
                for (&(addr, perm), record) in layout.iter().zip(pages.chunks_exact(4101)) {
                    // The public write API cannot alter read-only pages.
                    if perm == 2 {
                        vm.write_memory(addr, &record[5..]).unwrap();
                        restored += record[5..].len() as u64;
                    }
                }
            }
            enter(vm, c);
            out = run(vm, c, Some(events));
        }
        let wall = start.elapsed().as_nanos();
        let elapsed = cpu() - before;
        // Read the bridge count outside timing. Only completed writes count.
        if rx {
            // SAFETY: this thread owns the last successful invocation.
            restored = unsafe { rx_guest_restored() };
        }
        assert_eq!(
            restored,
            restore_bytes(c.name),
            "{} sample {sample} rx={rx}",
            c.name
        );
        assert_eq!(out, self.expected, "{} sample {sample} rx={rx}", c.name);
        // No sample is published until all output has been consumed and checked.
        assert!(events[..out[14] as usize] == self.expected_events[..]);
        // Check the bridge against the complete expected memory image.
        if rx {
            // SAFETY: retained run is current and the image covers n full pages.
            assert_eq!(
                unsafe { rx_guest_check(pages.as_ptr(), n, memory.as_ptr()) },
                0
            );
        } else {
            // Read back every mapped page through the retained instance.
            let vm = retained.as_mut().unwrap();
            // Every mapped byte must match the independent preparation instance.
            for (&(addr, _), image) in layout.iter().zip(memory.chunks_exact(4096)) {
                assert!(vm.read_memory(addr, 4096).unwrap() == image);
            }
        }
        (elapsed, wall, restored)
    }
}

// Bind the checked entry to its stack top, return sentinel and workload size.
fn entry_seed(stack_top: u64, limit: u64) -> [u64; 13] {
    let mut seed = [0; 13];
    seed[0] = 0xffff0000;
    seed[1] = stack_top;
    seed[7] = limit;
    seed
}

// Prepare the checked benchmark ABI, keeping initialized data out of cold admission.
fn guest(name: &str, raw: &[u8], rom: &[u8], limit: u64, answer: Option<u64>) {
    let blob = ProgramBlob::parse(raw.to_vec().into()).unwrap();
    let raw: ArcBytes = raw.to_vec().into();
    let m = module(raw.clone());
    let entry = |symbol: &str| {
        blob.exports()
            .find(|e| e == symbol)
            .unwrap()
            .program_counter()
    };
    let seed = entry_seed(m.memory_map().stack_address_high().into(), limit);
    let mut vm = m.instantiate().unwrap();
    // Only the DOOM module may issue external requests.
    if !rom.is_empty() {
        assert_eq!(blob.imports().iter().count(), 5);
        let hosts = IMPORTS.map(|sym| {
            blob.imports()
                .iter()
                .position(|i| i.unwrap() == sym)
                .unwrap() as u32
        });
        let mut c = Call {
            name: "doom-init",
            raw,
            rom,
            pc: entry("ext_initialize"),
            seed,
            hosts: Some(hosts),
            initialized: false,
        };
        measure(&c, &m, &mut vm, None);
        // Continue the untimed reference initialization, preserving its writable memory.
        c.pc = entry("ext_tick");
        c.name = "doom-tick";
        c.initialized = true;
        // The upstream golden identifies the next tick after exactly 1320 transitions.
        for _ in 0..1320 {
            enter(&mut vm, &c);
            run(&mut vm, &c, None);
        }
        measure(&c, &m, &mut vm, None);
    } else {
        let mut c = Call {
            name,
            raw,
            rom,
            pc: entry("run_checked"),
            seed,
            hosts: None,
            initialized: name == "pinky",
        };
        // Pinky starts with nine NES frames and controller setup in its initializer.
        if c.initialized {
            let checked = c.pc;
            c.pc = entry("initialize");
            enter(&mut vm, &c);
            run(&mut vm, &c, None);
            c.pc = checked;
        }
        measure(&c, &m, &mut vm, answer);
    }
}

const CASES: [(&str, u64, u64); 9] = [
    ("minimal", 1000, 2000),
    ("minimal", 100000, 200000),
    ("memset", 1000, 999),
    ("memset", 100000, 99999),
    ("sieve", 1000, 168),
    ("sieve", 10000, 1229),
    ("sieve", 100000, 9592),
    ("pinky", 1, 1),
    ("sieve", 10000000, 664579),
];

// Pinky has one frame workload with no size suffix.
fn case_name(family: &str, limit: u64) -> String {
    if family == "pinky" {
        family.to_owned()
    } else {
        format!("{family}-{limit}")
    }
}

// Dispatch isolated samples before touching any oracle or linker inputs.
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => (),
        [cmd] if cmd == "prepare" => (),
        [cmd, engine, name] if cmd == "sample" => return fixture::sample(engine, name),
        _ => panic!("usage: guests [prepare | sample ENGINE CASE]"),
    }
    // Link the original upstream ELF for JamV1 and run all eleven compiled cases.
    for (family, limit, answer) in CASES {
        let name = case_name(family, limit);
        guest(
            &name,
            &fs::read(format!("{family}.polkavm")).unwrap(),
            &[],
            limit,
            Some(answer),
        );
    }
    let mut cfg = polkavm_linker::Config::default();
    cfg.set_min_stack_size(16384);
    let raw = polkavm_linker::program_from_elf(
        cfg,
        InstructionSetKind::JamV1.into(),
        &fs::read("doom.elf").unwrap(),
    )
    .unwrap();
    guest("doom", &raw, &fs::read("doom1.wad").unwrap(), 0, None);
}
