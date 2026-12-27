// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Link the object from this invocation of run.sh.
fn main() {
    // Relink even when only xllc sources changed between runs.
    let path = std::env::var("PVM_BRIDGE").expect("use verification/pvm/run.sh");
    println!("cargo:rerun-if-env-changed=PVM_BRIDGE");
    println!("cargo:rerun-if-changed={path}");
    println!("cargo:rustc-link-arg={path}");
}
