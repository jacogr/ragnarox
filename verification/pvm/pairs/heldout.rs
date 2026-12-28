// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// PolkaVM acff91f crates/polkavm/src/tests.rs::run_riscv_test, unoptimized.
// Keep one mapped stack page for layout() even on register-only programs.
// The upstream ABI still enters main with SP zero. Failure traps, success returns.
fn heldout() {
    let names = fs::read_to_string("heldout/names.txt").unwrap();
    assert_eq!(names.lines().count(), 106);
    // Rebuild every test under the same JamV1 profile.
    for name in names.lines() {
        let elf = fs::read(format!("heldout/{name}.elf")).unwrap();
        let mut cfg = polkavm_linker::Config::default();
        cfg.set_optimize(false);
        cfg.set_strip(true);
        cfg.set_min_stack_size(4096);
        let bytes = polkavm_linker::program_from_elf(cfg, InstructionSetKind::JamV1.into(), &elf)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let raw: ArcBytes = bytes.into();
        let blob = ProgramBlob::parse(raw.clone()).unwrap();
        assert_eq!(blob.imports().iter().count(), 0);
        let pc = blob
            .exports()
            .find(|e| e == "main")
            .unwrap()
            .program_counter();
        let mut seed = [0; 13];
        seed[0] = 0xffff0000;
        let m = module(raw.clone());
        let c = Call {
            name,
            raw,
            rom: &[],
            pc,
            seed,
            hosts: None,
            initialized: false,
        };
        measure(&c, &m, &mut m.instantiate().unwrap(), None);
    }
}
