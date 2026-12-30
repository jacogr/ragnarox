# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Instrument copies of the checked guest drivers after an ordinary benchmark."""

import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess

import bench
import guests
from bench_compiler import fusion_enabled

OUT = bench.OUT.with_name("admission")
CASES = [name for name in guests.CASES if name.startswith("sieve-")]
FIELDS = ("index", "admit_ns", "admit_faults", "setup_ns", "setup_faults",
          "execute_ns", "execute_faults", "map_ns", "map_faults", "map_bytes")


def insert(path, anchor, before="", after=""):
    """Fail closed if a measurement site moves or becomes ambiguous."""
    text = path.read_text()
    # Each marker has exactly one source site.
    if text.count(anchor) != 1:
        raise ValueError(f"expected one {anchor} in {path}")
    path.write_text(text.replace(anchor, before + anchor + after))


def build():
    """Stage hooks away from the production interpreter and ordinary benchmark binary."""
    here = bench.HERE
    ref = OUT / "reference"
    shutil.copytree(here / "reference", ref, dirs_exist_ok=True)
    shutil.copytree("pvm", OUT / "pvm", dirs_exist_ok=True)
    bridge = OUT / "guest.xlls"
    shutil.copyfile(here / bridge.name, bridge)
    interp = OUT / "pvm/interpreter.xlls"
    insert(interp, "&import <rx-pvm:regions>", before="declare void @admission_mark(i32, i64)\n")
    insert(interp, "call void @llvm.memset.p0.i64(ptr ~table/offsets, i8 0, i64 %bytes, i1 false)",
           before="call void @admission_mark(i32 3, i64 %bytes)\n\t\t",
           after="\n\t\tcall void @admission_mark(i32 4, i64 0)")
    insert(bridge, "&import <rx-pvm:interpreter> {", after=" @admission_mark,")
    insert(bridge, "%exit = @host.prepared", before="call void @admission_mark(i32 2, i64 0)\n\t")
    driver = ref / "examples/guests.rs"
    shutil.copyfile(here / "admission.rs", ref / "examples/admission.rs")
    insert(driver, "fn main() {", before="mod admission;\nuse admission::admission_mark;\n")
    insert(driver, "let start = Instant::now();", after="\n        admission_mark(0, 0);")
    insert(driver, "assert_eq!(\n                    rx_guest_run(", before="admission_mark(1, 0);\n                ")
    insert(driver, "*retained = Some(module(c.raw.clone()).instantiate().unwrap());",
           after="\n                admission_mark(1, 0);")
    insert(driver, "retained.as_mut().unwrap().reset_memory().unwrap();", before="admission_mark(1, 0);\n                ")
    insert(driver, "enter(vm, c);", after="\n            admission_mark(2, 0);")
    insert(driver, "let wall = start.elapsed().as_nanos();", before="admission_mark(5, 0);\n        ")
    insert(driver, "(elapsed, wall, restored)\n", before="admission::report(sample, rx && admit);\n        ")

    isa = bench.native_isa(platform.machine(), platform.system()) or ""
    env = dict(os.environ, RX_BENCH_ISA=isa, RX_BENCH_OPT="O3",
               CARGO_HOME=str(bench.OUT.parent.resolve() / "cargo-home"),
               CARGO_TARGET_DIR=str(OUT.resolve() / "target"), PVM_BRIDGE=str(OUT.resolve() / "guest.o"))
    # Use the same explicit target as the ordinary release measurements.
    if isa:
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        env["RUSTFLAGS"] = " ".join(bench.rust_flags(bench.target_info(isa)))
    subprocess.run([here / "bench_compiler.py", "build", bridge, "-I", f"rx-pvm={OUT}/pvm",
                    "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                    "-I", "llvm=vendor/xllc-bindings/bindings/llvm",
                    "-I", "vendor/xllc-bindings/bindings/libc", "--emit=obj", "-O3",
                    "-o", env["PVM_BRIDGE"]], env=env, check=True)
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", "guests",
                    "--features", "polkavm-linker", "--manifest-path", ref / "Cargo.toml"],
                   env=env, check=True)
    return OUT.resolve() / "target/release/examples/guests"


def sample(binary, folder, engine, case):
    """Require the ordinary sample protocol plus one phase row per checked call."""
    run = subprocess.run([binary, "sample", engine, case], cwd=folder, text=True,
                         capture_output=True, check=True, timeout=600)
    samples = bench.samples(run.stdout.splitlines(), engine, case)
    for i, (row, line) in enumerate(zip(samples, run.stderr.splitlines(), strict=True)):
        row.update(zip(FIELDS, map(int, line.split(",")), strict=True))
        mapped = engine == "rx" and i < 2
        # The map interval is nested in execution and occurs once per admission.
        if (row["index"] != i or min(row.values()) < 0 or row["execute_ns"] < row["map_ns"]
                or row["admit_ns"] + row["setup_ns"] + row["execute_ns"] > row["wall_ns"]
                or row["execute_faults"] < row["map_faults"] or bool(row["map_bytes"]) != mapped
                or (not mapped and (row["map_ns"] or row["map_faults"]))):
            raise ValueError(f"invalid phase record for {engine} {case} {i}")
    return samples


def measure(binary, data):
    """Keep process and engine ordering identical to the corresponding default pass."""
    folder = bench.OUT / "guests"
    result = {}
    for case in CASES:
        path = folder / f"{case}.fixture"
        digest = data["guests"]["fixtures"][case]
        # Check both ends of the run against the measured program and oracle.
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"stale fixture for {case}")
        rounds = [{k: sample(binary, folder, k, case) for k in order}
                  for order in data["guests"]["order"]]
        # Reject changes while either engine was sampling.
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"changed fixture for {case}")
        result[case] = rounds
    return result


def summary(results):
    """Report each phase independently. The uninstrumented report owns overall timings."""
    lines = ["## Sieve admission diagnostics", "",
             "Median µs / minor faults per phase over six processes per engine.",
             "Execution excludes the separately timed offset map. Dashes indicate no map probe.", "",
             "| Case | Engine | Call | Admission | Setup | Execution | Map |",
             "|---|---|---|---:|---:|---:|---:|"]
    for case, rounds in results.items():
        for key, name in zip(bench.ENGINES, ("Ragnaröx", "PolkaVM"), strict=True):
            for i, label in enumerate(("Process-first", "Fresh")):
                rows = [r[key][i] for r in rounds]
                cells = [case, name, label]
                for phase in ("admit", "setup", "execute", "map"):
                    # Only the bridge exposes a distinct map initialization interval.
                    if phase == "map" and key != "rx":
                        cells.append("—")
                        continue
                    values = []
                    for unit in ("ns", "faults"):
                        values.append(statistics.median(
                            r[f"{phase}_{unit}"] - (r[f"map_{unit}"] if phase == "execute" else 0)
                            for r in rows))
                    cells.append(f"{values[0] / 1000:.1f} / {values[1]:g}")
                lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Bind the diagnostic to a matching benchmark report from the same host and checkout."""
    data = json.loads((bench.OUT / "results.json").read_text())
    bench.summary(data)
    # A probe replay must describe the same build and checkout.
    if (data["arch"] != platform.machine() or data["os"] != platform.system()
            or data["compiler"] != bench.output(os.environ["XLLC"], "--version")
            or data["revision"] != bench.output("git", "rev-parse", "HEAD") or data["dirty"]
            or data["dispatch"] != "musttail" or data["pvm_fusion"] is not fusion_enabled()
            or data["optimization"] != "O3"):
        raise ValueError("expected a clean matching benchmark at HEAD")
    OUT.mkdir(parents=True, exist_ok=True)
    for name in ("summary.md", "phases.json"):
        (OUT / name).unlink(missing_ok=True)
    results = measure(build(), data)
    (OUT / "phases.json").write_text(json.dumps(results, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(results))


if __name__ == "__main__":
    main()
