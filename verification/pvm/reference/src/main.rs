// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use polkavm::{
    BackendKind, CacheModel, CompileError, Config, CostModelKind, Engine, GasMeteringKind,
    InterruptKind, MemoryProtection, Module, ModuleConfig, ProgramBlob, ProgramCounter,
    ProgramParts, Reg,
};
use polkavm_common::program::InstructionSetKind;

mod corpus;
use corpus::Frozen;

extern "C" {
    fn rx_probe(
        wire: *const u8,
        len: u64,
        seed: *const u64,
        gas: u64,
        event: u64,
        frozen: u64,
        out: *mut u64,
        bytes: *mut u8,
    ) -> i64;
}

struct Snapshot {
    words: [u64; 18],
    memory: [u8; 8192],
    status: i64,
}

// Borrow fixed buffers across the xllc ABI and capture one prefix.
fn probe(
    wire: &[u8],
    seed: &[u64; 13],
    gas: u64,
    event: u64,
    initial: Option<&[u8; 8192]>,
) -> Snapshot {
    let mut s = Snapshot {
        words: [0; 18],
        memory: initial.copied().unwrap_or([0; 8192]),
        status: -1,
    };
    // SAFETY: bridge.xlls borrows these disjoint arrays only during this call.
    // The wire has exactly len readable bytes. Both outputs cover the maximum writes.
    s.status = unsafe {
        rx_probe(
            wire.as_ptr(),
            wire.len() as u64,
            seed.as_ptr(),
            gas,
            event,
            u64::from(initial.is_some()),
            s.words.as_mut_ptr(),
            s.memory.as_mut_ptr(),
        )
    };
    s
}

struct Runner {
    engine: Engine,
    profile: ModuleConfig,
    snapshots: usize,
}

impl Runner {
    // Require the JamV1 comparison profile and disallow backend fallback.
    fn new() -> Self {
        let mut config = Config::default();
        config.set_backend(Some(BackendKind::Interpreter));
        config.set_allow_dynamic_paging(true);
        let engine = Engine::new(&config).unwrap();
        assert_eq!(engine.backend(), BackendKind::Interpreter);
        let mut profile = ModuleConfig::new();
        profile.set_page_size(4096);
        profile.set_dynamic_paging(true);
        profile.set_gas_metering(Some(GasMeteringKind::Sync));
        profile.set_cost_model(Some(CostModelKind::Full(CacheModel::L2Hit)));
        Self {
            engine,
            profile,
            snapshots: 0,
        }
    }

    // Wrap the same raw section consumed by the local validator.
    fn blob(wire: &[u8]) -> ProgramBlob {
        let mut parts = ProgramParts::empty(InstructionSetKind::JamV1);
        parts.code_and_jump_table = wire.to_vec().into();
        ProgramBlob::from_parts(parts).unwrap()
    }

    // Keep reference and paper expectations separate for final terminators.
    fn admission(&self, wire: &[u8], rx: bool, reference: bool) {
        assert_eq!(
            probe(wire, &[0; 13], 0, u64::MAX, None).status,
            i64::from(rx),
            "opcode {wire:?}"
        );
        // Only a validation refusal counts as a negative result.
        match Module::from_blob(&self.engine, &self.profile, Self::blob(wire)) {
            Ok(_) => assert!(reference, "unexpected approval {wire:?}"),
            Err(CompileError::ValidationFailed(..)) => {
                assert!(!reference, "unexpected rejection {wire:?}")
            }
            Err(e) => panic!("module error {wire:?}: {e}"),
        }
    }

    // Expected pairs fix the interrupt count, cause and detail independently of either VM.
    fn compare(
        &mut self,
        wire: &[u8],
        seed: [u64; 13],
        gas: u64,
        expected: &[(u64, u64)],
        price: Option<i64>,
    ) {
        self.execute(wire, seed, gas, expected, price, None);
    }

    // Compare a live reference and local replay, optionally against frozen observations too.
    fn execute(
        &mut self,
        wire: &[u8],
        seed: [u64; 13],
        gas: u64,
        expected: &[(u64, u64)],
        price: Option<i64>,
        frozen: Option<&Frozen>,
    ) {
        let module = Module::from_blob(&self.engine, &self.profile, Self::blob(wire)).unwrap();
        let cost = module.calculate_gas_cost_for(ProgramCounter(0)).unwrap();
        // Check independently priced examples before comparing both implementations.
        if let Some(value) = price {
            assert_eq!(cost, value, "price {wire:?}");
        }
        let mut vm = module.instantiate().unwrap();
        // Only frozen cases begin with an upper mapping and nonzero data.
        let initial = frozen.map(|_| std::array::from_fn::<_, 8192, _>(|i| (i * 17 + 3) as u8));
        let mut size = if initial.is_some() { 8192u32 } else { 4096 };
        vm.zero_memory_with_memory_protection(65536, size, MemoryProtection::ReadWrite)
            .unwrap();
        // Install the exact same initial image on both sides.
        if let Some(data) = &initial {
            vm.write_memory(65536, data).unwrap();
        }
        // Initialize even the registers the fixture should leave untouched.
        for (i, value) in seed.into_iter().enumerate() {
            vm.set_reg(Reg::from_raw(i as u32).unwrap(), value);
        }
        vm.set_gas(gas.try_into().unwrap());
        vm.set_next_program_counter(ProgramCounter(0));
        // Bound execution by the expected sequence of interrupts.
        for (n, &cause) in expected.iter().enumerate() {
            let context = format!("wire={wire:?} seed={seed:?} gas={gas} event={n}");
            let s = probe(wire, &seed, gas, n as u64, initial.as_ref());
            assert_eq!(s.status, i64::from(size), "{context}");
            // Translate public interrupt variants to the local reason and payload.
            let interrupt = match vm.run().unwrap() {
                InterruptKind::Finished => (1, 0),
                InterruptKind::Trap => (2, 0),
                InterruptKind::NotEnoughGas => (3, 0),
                InterruptKind::Segfault(f) => (4, u64::from(f.page_address)),
                InterruptKind::Ecalli(id) => (5, u64::from(id)),
                other => panic!("{context} {other:?}"),
            };
            assert_eq!(interrupt, cause, "{context}");
            // Psi resets terminal PCs. Interrupts retain the instruction that caused them.
            let pc = match cause.0 {
                1 | 2 => 0,
                _ => u64::from(vm.program_counter().unwrap().0),
            };
            let header = [
                u64::try_from(cost).unwrap(),
                cause.0,
                cause.1,
                pc,
                u64::try_from(vm.gas()).unwrap(),
            ];
            assert_eq!(s.words[..5], header, "{context}");
            // Check all registers at suspension as well as termination.
            for i in 0..13 {
                assert_eq!(
                    s.words[5 + i],
                    vm.reg(Reg::from_raw(i as u32).unwrap()),
                    "{context} r{i}"
                );
            }
            assert!(
                vm.is_memory_accessible(65536, size, MemoryProtection::ReadWrite),
                "{context}"
            );
            assert_eq!(
                vm.is_memory_accessible(69632, 4096, MemoryProtection::Read),
                size == 8192,
                "{context}"
            );
            let memory = vm.read_memory(65536, size).unwrap();
            // Report only the first differing byte of the complete image.
            if let Some(pos) = memory.iter().zip(s.memory.iter()).position(|(a, b)| a != b) {
                panic!(
                    "{context} +{pos}: reference={} local={}",
                    memory[pos], s.memory[pos]
                );
            }
            // Preserve the historical raw reference PC before outer normalization.
            if let Some(case) = frozen {
                assert_eq!(vm.program_counter().map(|pc| pc.0), case.pc, "{context}");
                case.check(&s, seed, initial.as_ref().unwrap());
            }
            self.snapshots += 1;
            // Keep the reference instance live across both kinds of suspension.
            match cause {
                (4, 69632) => {
                    vm.zero_memory_with_memory_protection(69632, 4096, MemoryProtection::ReadWrite)
                        .unwrap();
                    size = 8192;
                }
                (5, id) => vm.set_reg(Reg::A0, vm.reg(Reg::A0).wrapping_add(id)),
                _ => assert_eq!(n + 1, expected.len()),
            }
        }
    }
}

// Advance the reproducible xorshift64 stream by one word.
fn draw(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

// Run fixed admission and execution witnesses before generated cases.
fn main() {
    let mut runner = Runner::new();
    runner.admission(&[0, 0, 1, 0, 1], true, true);
    runner.admission(&[0, 0, 1, 255, 1], false, false);
    runner.admission(&[0, 0, 1, 1, 1], true, false);
    runner.admission(&[0, 0, 1, 170, 1], true, false);
    let mut seed = [0; 13];
    seed[0] = 0xffff0000;
    seed[12] = 69632;
    runner.compare(&[0, 0, 1, 0, 1], seed, 2, &[(2, 0)], Some(2));
    runner.compare(&[0, 0, 2, 50, 0, 1], seed, 21, &[(3, 0)], Some(22));
    runner.compare(&[0, 0, 2, 50, 0, 1], seed, 22, &[(1, 0)], Some(22));
    runner.compare(
        &[0, 0, 6, 10, 5, 10, 7, 50, 0, 21],
        seed,
        101,
        &[(5, 5), (5, 7), (1, 0)],
        Some(101),
    );
    runner.compare(
        &[0, 0, 8, 31, 4, 255, 15, 1, 0, 255, 0, 129],
        seed,
        100,
        &[(4, 69632), (2, 0)],
        None,
    );
    runner.compare(
        &[0, 0, 4, 129, 241, 255, 0, 9],
        seed,
        25,
        &[(4, 69632), (2, 0)],
        Some(25),
    );
    println!(
        "4 admission checks (2 expected GP-PVM-004 differences), 6 fixed executions, {} snapshots",
        runner.snapshots
    );
    corpus::run(&mut runner);
    let mut state = 0x5081_2026_d1ff_0001;
    // Visit each three-register opcode equally often.
    for op in 190..=230 {
        // Vary aliases, destination high bits and full-width inputs.
        for _ in 0..64 {
            let wire = [
                0,
                0,
                4,
                op,
                draw(&mut state) as u8,
                draw(&mut state) as u8,
                0,
                9,
            ];
            let regs = std::array::from_fn(|_| draw(&mut state));
            runner.compare(&wire, regs, 1000, &[(2, 0)], None);
        }
    }
    println!(
        "2624 generated executions, {} total snapshots matched",
        runner.snapshots
    );
}
