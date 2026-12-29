// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One process, one interpreter, eleven identical full-invocation workloads.
use polkavm::{
    BackendKind, CacheModel, Config, CostModelKind, Engine, GasMeteringKind, InterruptKind,
    MemoryProtection, Module, ModuleConfig, ProgramBlob, ProgramCounter, ProgramParts, RawInstance,
    Reg,
};
use polkavm_common::program::InstructionSetKind;
use std::time::Instant;

extern "C" {
    fn rx_perf_prepare(wire: *const u8, len: u64) -> u64;
    fn rx_perf_run(
        seed: *const u64,
        gas: u64,
        pairs: u64,
        initial: *const u8,
        out: *mut u64,
    ) -> u64;
    fn rx_perf_check(pairs: u64, expected: *const u8) -> u64;
}

const FILL: [u8; 8192] = [33; 8192];

struct Case<'a> {
    name: &'a str,
    wire: Vec<u8>,
    gas: u64,
    pairs: u32,
    initial: [u8; 8192],
    memory: [u8; 8192],
    seed: [u64; 13],
    expected: [u64; 15],
}

// Decode the frozen independent expectations before starting either clock.
fn parse(line: &str) -> Case<'_> {
    let mut fields = line.split_whitespace();
    let name = fields.next().unwrap();
    let hex = fields.next().unwrap();
    assert_eq!(hex.len() % 2, 0);
    let wire = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let gas = fields.next().unwrap().parse().unwrap();
    let pairs = fields.next().unwrap().parse().unwrap();
    assert!(matches!(pairs, 0 | 1 | 64));
    let offset: usize = fields.next().unwrap().parse().unwrap();
    let mut initial = FILL;
    let mut memory = FILL;
    // The two word values describe the initial image and the final oracle.
    for buf in [&mut initial, &mut memory] {
        let value: u64 = fields.next().unwrap().parse().unwrap();
        // Memoryless cases carry placeholders and map no pages.
        if pairs != 0 {
            buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    let mut expected = [0; 15];
    expected[13] = 7; // Every fixture deliberately leaves seven gas.
    expected[14] = fields.next().unwrap().parse().unwrap();
    let mut reg = || u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
    let seed = std::array::from_fn(|_| reg());
    // Use the independent fixture register oracle for both engines.
    for r in &mut expected[..13] {
        *r = reg();
    }
    assert!(fields.next().is_none());
    Case {
        name,
        wire,
        gas,
        pairs,
        initial,
        memory,
        seed,
        expected,
    }
}

// Match Ragnarok's synchronous JamV1 profile. Never silently time a compiler.
fn prepare(c: &Case) -> RawInstance {
    let mut config = Config::default();
    config.set_backend(Some(BackendKind::Interpreter));
    config.set_allow_dynamic_paging(c.pairs != 0);
    let engine = Engine::new(&config).unwrap();
    assert_eq!(engine.backend(), BackendKind::Interpreter);
    let mut parts = ProgramParts::empty(InstructionSetKind::JamV1);
    parts.code_and_jump_table = c.wire.clone().into();
    let mut profile = ModuleConfig::new();
    profile.set_page_size(4096);
    profile.set_dynamic_paging(c.pairs != 0);
    profile.set_gas_metering(Some(GasMeteringKind::Sync));
    profile.set_cost_model(Some(CostModelKind::Full(CacheModel::L2Hit)));
    let blob = ProgramBlob::from_parts(parts).unwrap();
    Module::from_blob(&engine, &profile, blob)
        .unwrap()
        .instantiate()
        .unwrap()
}

// Reuse lowered code but reinstall all guest inputs before every request.
fn invoke(vm: &mut RawInstance, c: &Case, out: &mut [u64; 15]) {
    vm.reset_memory().unwrap();
    // Leave two pages unmapped after every pair, including the last one.
    for pair in 0..c.pairs {
        let addr = 65536 + pair * 16384;
        vm.zero_memory_with_memory_protection(addr, 8192, MemoryProtection::ReadWrite)
            .unwrap();
        vm.write_memory(addr, if pair == 0 { &c.initial } else { &FILL })
            .unwrap();
    }
    // Reset even untouched registers to catch stale state on reuse.
    for (i, &value) in c.seed.iter().enumerate() {
        vm.set_reg(Reg::from_raw(i as u32).unwrap(), value);
    }
    vm.set_gas(c.gas.try_into().unwrap());
    vm.set_next_program_counter(ProgramCounter(0));
    // Both host functions mutate registers only. Count every reply.
    loop {
        // Resume only the two fixture callbacks. Any other interruption fails.
        match vm.run().unwrap() {
            InterruptKind::Finished => break,
            InterruptKind::Ecalli(13) => vm.set_reg(Reg::A0, vm.reg(Reg::A0).wrapping_add(1)),
            InterruptKind::Ecalli(14) => {
                vm.set_reg(Reg::A1, vm.reg(Reg::A1).wrapping_add(vm.reg(Reg::A0)))
            }
            other => panic!("{}: {other:?}", c.name),
        }
        out[14] += 1;
    }
    out[13] = vm.gas().try_into().unwrap();
    // Include publishing the register file in both timed paths.
    for (i, value) in out[..13].iter_mut().enumerate() {
        *value = vm.reg(Reg::from_raw(i as u32).unwrap());
    }
}

// Inspect all mapped bytes and both pages of each sparse hole outside timing.
fn check(vm: &mut RawInstance, c: &Case) {
    // Only the first pair has a guest word. All other bytes remain canaries.
    for pair in 0..c.pairs {
        let addr = 65536 + pair * 16384;
        assert!(vm.is_memory_accessible(addr, 8192, MemoryProtection::ReadWrite));
        let expected = if pair == 0 { &c.memory } else { &FILL };
        assert!(
            vm.read_memory(addr, 8192).unwrap() == expected[..],
            "bad memory in {}",
            c.name
        );
        // Check each hole independently so a single stray page fails.
        for gap in [8192, 12288] {
            assert!(!vm.is_memory_accessible(addr + gap, 4096, MemoryProtection::Read));
        }
    }
}

// Process CPU can be quantized on short workloads. Preserve zero readings.
fn cpu_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is writable and its layout matches the host system header.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

// Run one engine per process and print only fully checked observations.
fn main() {
    // Historical diagnostics pass only the engine and process the whole fixture.
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (engine, selected) = match args.as_slice() {
        [engine] => (engine, None),
        [mode, engine, case] if mode == "sample" => (engine, Some(case.as_str())),
        _ => panic!("expected ENGINE or sample ENGINE CASE"),
    };
    assert!(matches!(engine.as_str(), "rx" | "polkavm"));
    let rx = engine == "rx";
    let cases: Vec<_> = include_str!("micro.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter(|line| selected.is_none() || line.split_whitespace().next() == selected)
        .map(parse)
        .collect();
    // A timed child must have exactly one workload and no previous engine calls.
    if selected.is_some() {
        assert_eq!(cases.len(), 1);
    }
    let calls = if selected.is_some() { 14 } else { 13 };
    // Keep wire buffers live across the entire process and isolate each program.
    for c in &cases {
        let mut vm = None;
        // The second admission follows a checked process-first invocation.
        for sample in 0..calls {
            let admit = sample == 0 || (selected.is_some() && sample == 1);
            // Drop prior state outside the timed interval, before allocating a new instance.
            if admit {
                vm = None;
            }
            let mut out = [0; 15];
            let cpu = cpu_ns();
            let start = Instant::now();
            // Start both timers before any engine-specific setup.
            if rx {
                // SAFETY: single thread. The wire stays live through the last check.
                // All buffers below are disjoint, fixed-size and valid for each call.
                unsafe {
                    // Validate the borrowed wire on both admissions.
                    if admit {
                        assert_eq!(rx_perf_prepare(c.wire.as_ptr(), c.wire.len() as u64), 0);
                    }
                    assert_eq!(
                        rx_perf_run(
                            c.seed.as_ptr(),
                            c.gas,
                            c.pairs.into(),
                            c.initial.as_ptr(),
                            out.as_mut_ptr()
                        ),
                        0
                    );
                }
            } else {
                // Retain the PolkaVM instance and its lowered code for subsequent calls.
                if admit {
                    vm = Some(prepare(c));
                }
                invoke(vm.as_mut().unwrap(), c, &mut out);
            }
            // Stop timing before checking the independent oracle and inspecting memory.
            let wall = start.elapsed().as_nanos();
            let cpu = cpu_ns() - cpu;
            assert_eq!(out, c.expected, "{} {} sample {}", engine, c.name, sample);
            // Inspect each engine through its own memory access API.
            if let Some(vm) = vm.as_mut() {
                check(vm, c);
            } else {
                // SAFETY: same retained invocation, expected covers a full page pair.
                assert_eq!(
                    unsafe { rx_perf_check(c.pairs.into(), c.memory.as_ptr()) },
                    0
                );
            }
            println!("{},{},{},{},{}", engine, c.name, sample, cpu, wall);
        }
    }
}
