#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare three one-shot BLAKE2b-256 implementations in one process."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
from statistics import median
import subprocess
import sys
import tempfile

import generate

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import bench

ROOT = bench.ROOT
OUT = ROOT / "build/verification/hash/trial"
ARMS = ("current", "fixed", "lanes")


def compile_object(source, obj, level, imports=()):
    """Use the native wrapper's normal architecture flags for every arm."""
    flags = [level, "--emit=obj", "--clang-arg=-fPIC"]
    subprocess.run([ROOT / "tools/native-xllc", "build", source, *imports, *flags, "-o", obj],
                   cwd=ROOT, check=True)
    return flags


def text_bytes(work, arm):
    """Measure each standalone release bridge including its common dependencies."""
    directory = ROOT / "lib/hash" if arm == "current" else work / arm
    imports = ["-I", "lib=vendor/xllc-lib/lib", "-I", "llvm=vendor/xllc-bindings/bindings/llvm",
               "-I", f"rx-hash={directory}"]
    obj = work / f"{arm}.o"
    compile_object(HERE.parent / "bridge.xlls", obj, "-O3", imports)
    # Native Darwin uses Mach-O, while both workflow hosts use ELF.
    if platform.system() == "Darwin":
        data = bench.capture("size", "-m", obj)
        return int(re.search(r"Section \(__TEXT, __text\):\s+(\d+)", data)[1])
    data = bench.capture("size", "-A", "-d", obj)
    return int(re.search(r"(?m)^\.text\s+(\d+)", data)[1])


def build(work, level):
    """Compile one module with the same three bridges at each optimization level."""
    cpu, rust = bench.targets(platform.machine())
    obj = work / f"{level}.o"
    binary = work / f"trial{level}"
    flags = compile_object(work / "bridge.xlls", obj, level)
    driver = ["--edition=2021", "-O", *rust]
    subprocess.run(["rustc", HERE / "main.rs", *driver, "-C", f"link-arg={obj}", "-o", binary],
                   cwd=ROOT, check=True)
    return binary, {"native_flags": flags + [f"--clang-arg={arg}" for arg in cpu], "rust_flags": driver,
                    "object_sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
                    "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}


def groups(lines):
    """Use the baseline validator and add the direct scalar-to-SIMD paired comparison."""
    results = bench.samples(lines, arms=ARMS)
    # Preserve the pairing even if the fastest implementation varies across rounds.
    for group in results:
        group["current_over"] = group.pop("median_ragnarox_over")
        times = [s["elapsed_ns"] for s in group["samples"]]
        group["fixed_over_lanes"] = median(t["fixed"] / t["lanes"] for t in times)
    return results


def summary(report):
    """Display latency and median paired ratios, separately by offset."""
    lines = ["## BLAKE2b-256 compression trial", "", ", ".join(report["host"]["identity"]),
             "", f"Commit `{report['commit']}`, CPU {report['cpu']}, O3. Both levels passed all digest checks.",
             "", "Standalone O3 bridge text bytes " + ", ".join(f"{k} {v}" for k, v in report["text_bytes"].items()),
             "", "Times are ns per digest. Ratios above one favor the denominator.",
             "", "| Bytes | Offset | Current | Fixed | Lanes | Current/fixed | Current/lanes | Fixed/lanes |",
             "|---:|---:|---:|---:|---:|---:|---:|---:|"]
    # One row corresponds to one alignment and one message size.
    for group in report["groups"]:
        cells = [f"{group['median_ns'][a]:.1f}" for a in ARMS]
        cells += [f"{group['current_over'][a]:.3f}×" for a in ARMS[1:]]
        cells.append(f"{group['fixed_over_lanes']:.3f}×")
        lines.append(f"| {group['bytes']} | {group['offset']} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Check all arms at O0 and O3, then optionally time the O3 build."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only validate digests and build sizes")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    data = bench.inventory()
    sizes = [f"{size}:{bench.calls(size)}" for size in bench.SIZES]
    machine = bench.host()
    clang = os.environ.get("CLANG") or Path(os.environ.get("LLVM_BIN", "")) / "clang"
    report = {"commit": bench.capture("git", "rev-parse", "HEAD"), "host": machine,
              "cpu": "unpinned", "arms": ARMS, "warmups": 1, "rounds": len(bench.ORDERS),
              "inventory_sha256": hashlib.sha256(data).hexdigest(),
              "xllc": bench.capture(Path(os.environ.get("XLLC", ROOT / "build/xllc")).resolve(), "--version"),
              "clang": bench.capture(clang, "--version"), "rustc": bench.capture("rustc", "-Vv")}
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        report["sources"] = generate.bridge(ROOT, work)
        report["text_bytes"] = {arm: text_bytes(work, arm) for arm in ARMS}
        debug, report["debug"] = build(work, "-O0")
        release, report["release"] = build(work, "-O3")
        # Linux children inherit the verified singleton CPU mask through exec.
        if platform.system() == "Linux":
            cpu = min(os.sched_getaffinity(0))
            os.sched_setaffinity(0, {cpu})
            # Do not publish unpinned runner measurements.
            if os.sched_getaffinity(0) != {cpu}:
                raise RuntimeError("CPU binding failed")
            report["cpu"] = cpu
        subprocess.run([debug, "check", *sizes], input=data, check=True)
        schedule = "check" if args.check else ",".join(bench.ORDERS)
        raw = subprocess.check_output([release, schedule, *sizes], input=data)
        print("All digest checks passed at O0/O3. Standalone O3 text bytes", report["text_bytes"])
        # Validation mode never publishes a timing report.
        if args.check:
            return
        report["groups"] = groups(raw.decode().splitlines())
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Keep analysis importable without compiling a benchmark.
if __name__ == "__main__":
    main()
