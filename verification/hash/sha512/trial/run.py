#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare SHA-512 variants and unrestricted references in two balanced launches."""

import argparse
import csv
import hashlib
from itertools import permutations
import json
import os
from pathlib import Path
import platform
import re
import shlex
from statistics import median
import subprocess
import sys
import tempfile
import tomllib

import generate

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import bench
import bench_sha512 as sha

OUT = bench.ROOT / "build/verification/hash/sha512-trial"
DARWIN = platform.system() == "Darwin"


def digest(path):
    """Identify exact trial inputs and build outputs."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def driver(work):
    """Use one release driver and the same two references in all processes."""
    cpu, rust = bench.targets(platform.machine())
    env = dict(os.environ, RUSTFLAGS=" ".join(rust), CARGO_TARGET_DIR=str(work / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    manifest = ["--locked", "--manifest-path", HERE.parent / "Cargo.toml"]
    subprocess.run(["cargo", "fetch", *manifest], env=env, check=True)
    libs = shlex.split(bench.capture("pkg-config", "--libs", "libcrypto"))
    link = [part for arg in libs for part in ("-C", f"link-arg={arg}")]
    args = ["--offline", "--release", "--features", "trial"]
    subprocess.run(["cargo", "rustc", *manifest, *args, "--", *link], env=env, check=True)
    binary = work / "target/release/bench-sha512"
    clang = os.environ.get("CLANG") or Path(os.environ.get("LLVM_BIN", "")) / "clang"
    packages = tomllib.loads((HERE.parent / "Cargo.lock").read_text())["package"]
    return binary, {"crates": {p["name"]: p["version"] for p in packages},
                    "native_flags": ["--emit=obj", "--clang-arg=-fPIC", *(f"--clang-arg={a}" for a in cpu)],
                    "rust_flags": rust, "cargo_flags": ["--locked", *args], "link": libs,
                    "xllc": bench.capture(Path(os.environ.get("XLLC", bench.ROOT / "build/xllc")).resolve(), "--version"),
                    "clang": bench.capture(clang, "--version"), "rustc": bench.capture("rustc", "-Vv"),
                    "cargo": bench.capture("cargo", "-V"), "lock": digest(HERE.parent / "Cargo.lock"),
                    "driver": digest(binary), "bridge": digest(HERE.parent / "bridge.xlls")}


def instructions(name, asm):
    """Check optional opcodes in the linked library, including the portable controls."""
    ops = ("sha512h", "sha512h2", "sha512su0", "sha512su1")
    counts = {op: len(re.findall(rf"\s{op}\b", asm)) for op in ops}
    # A missing hardware path or an unexpected ISA dependency invalidates the run.
    if (name == "arm" and not all(counts.values())) or (name != "arm" and any(counts.values())):
        raise ValueError(f"{name} unexpected instructions {counts}")
    return counts


def library(work, name, source):
    """Build isolated O0 and O3 shared libraries with the same public ABI."""
    directory = work / name
    directory.mkdir()
    module = directory / "sha512.xlls"
    module.write_text(generate.variant(source, name))
    result = {"source": digest(module)}
    llvm = Path(os.environ["LLVM_BIN"])
    clang = os.environ.get("CLANG") or llvm / "clang"
    imports = ["-I", f"rx-hash={directory}", "-I", "lib=vendor/xllc-lib/lib",
               "-I", "llvm=vendor/xllc-bindings/bindings/llvm"]
    # Export only the two borrowed-slice adapters to prevent symbol interposition.
    if DARWIN:
        shared = ["-dynamiclib", "-Wl,-exported_symbol,_rx_sha512", "-Wl,-exported_symbol,_rx_sha512_parts"]
    # The Linux ELF version script makes every helper private to its own mapping.
    else:
        script = work / "exports.map"
        script.write_text("{ global: rx_sha512; rx_sha512_parts; local: *; };\n")
        shared = ["-shared", "-Wl,-z,defs", f"-Wl,--version-script={script}"]
    # Check both optimization levels. Only the release object contributes timings.
    for level in (0, 3):
        obj = directory / f"O{level}.o"
        lib = work / f"{name}{level}.so"
        subprocess.run([bench.ROOT / "tools/native-xllc", "build", HERE.parent / "bridge.xlls",
                        f"-O{level}", "--emit=obj", "--clang-arg=-fPIC", *imports, "-o", obj],
                       cwd=bench.ROOT, check=True)
        subprocess.run([clang, *shared, obj, "-o", lib], check=True)
        result[f"O{level}"] = {"object": digest(obj), "library": digest(lib)}
    asm = bench.capture(llvm / "llvm-objdump", "-d", lib)
    (work / f"{name}.asm").write_text(asm + "\n")
    result["instructions"] = instructions(name, asm)
    section = "__text" if DARWIN else r"\.text"
    sizes = bench.capture(llvm / "llvm-size", "-A", "-d", obj)
    result["text_bytes"] = int(re.search(rf"(?m)^{section}\s+(\d+)", sizes)[1])
    return result


def schedule(count):
    """Balance positions and immediate predecessors within a Williams design."""
    # Odd panels need mirrored rows to cover every predecessor equally.
    if count not in (4, 5):
        raise ValueError(count)
    first = (0, 1, 3, 2) if count == 4 else (0, 1, 4, 2, 3)
    rows = ["".join(str((i + j) % count) for i in first) for j in range(count)]
    return rows + [row[::-1] for row in rows]


def samples(lines, arms, reverse):
    """Reject missing cases or reordered rounds and retain all paired ratios."""
    reader = csv.reader(lines)
    cases = [(n, offset) for n in sha.SIZES for offset in (0, 1)]
    orders = schedule(len(arms))
    # Reverse both the workload and order sequence in the second process.
    if reverse:
        cases.reverse()
        orders.reverse()
    groups = {}
    # Use the full SHA-512 inventory from the ordinary benchmark.
    for n, offset in cases:
        count = sha.calls(n)
        # Each sufficiently large input is timed both contiguous and split.
        for shape in ((1, 3) if n >= 64 else (1,)):
            rows = []
            # Require equal calls per arm and positive raw elapsed times.
            for index, order in enumerate(orders, 1):
                line = next(reader, [])
                expected = list(map(str, (shape, n, offset, index, count, order)))
                # Fail before admitting any mismatched pass into the summary.
                if line[:6] != expected or len(line) != 6 + len(arms):
                    raise ValueError(f"expected {expected}, got {line}")
                ns = dict(zip(arms, map(int, line[6:]), strict=True))
                # Zero times indicate an empty or unmeasurable interval.
                if min(ns.values()) <= 0:
                    raise ValueError("invalid elapsed time")
                rows.append({"order": order, "elapsed_ns": ns})
            times = {a: median(row["elapsed_ns"][a] / count for row in rows) for a in arms}
            ratios = {f"{a}/{b}": median(row["elapsed_ns"][a] / row["elapsed_ns"][b] for row in rows)
                      for a, b in permutations(arms, 2)}
            groups[f"{shape}/{n}/{offset}"] = {"calls": count, "samples": rows, "median_ns": times,
                                               "mib_per_second": {a: n * 1e9 / (2**20 * times[a]) for a in arms},
                                               "ratios": ratios}
    # Never accept a duplicate tail.
    if next(reader, None) is not None:
        raise ValueError("extra trial output")
    return groups


def summary(report):
    """Report each launch separately so drift and mapping effects remain visible."""
    arms = report["arms"]
    sizes = [f"{name} {lib['text_bytes']}" for name, lib in report["libraries"].items()]
    ratios = [f"{a}/{b}" for a in arms[1:-2] for b in ("current", "sha2", "OpenSSL")]
    lines = ["## SHA-512 compression", "", ", ".join(report["host"]["identity"]),
             "", f"Commit {report['commit']}, CPU {report['cpu']}, O0 and O3 digests verified.",
             "", "Standalone O3 bridge text bytes " + ", ".join(sizes), "",
             "Times are ns per digest. Each ratio pairs one round. Below one favors the numerator.",
             "", report["build"]["xllc"], "", report["openssl"][0]]
    # Each launch includes the same 96 cases in its actual execution order.
    for mode, groups in report["runs"].items():
        labels = ["Spans/bytes/offset", *arms, *ratios]
        lines += ["", f"### {mode}", "", "| " + " | ".join(labels) + " |", "|" + "---:|" * len(labels)]
        # Keep the complete matrix available in the job summary.
        for key, group in groups.items():
            cells = [f"{group['median_ns'][a]:.1f}" for a in arms]
            cells += [f"{group['ratios'][k]:.4f}" for k in ratios]
            lines.append("| " + " | ".join([key, *cells]) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Probe the host, verify every digest and run only supported release paths."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify builds and digests without timing")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    data = sha.inventory()
    sizes = [f"{n}:{sha.calls(n)}" for n in sha.SIZES]
    report = {"host": bench.host(), "commit": bench.capture("git", "rev-parse", "HEAD"),
              "cpu": "unpinned", "inventory_sha256": hashlib.sha256(data).hexdigest(),
              "warmups": 1, "runs": {}}
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        binary, report["build"] = driver(work)
        # Bind Linux probes and all subsequent children to the same allowed CPU.
        if platform.system() == "Linux":
            report["cpu"] = min(os.sched_getaffinity(0))
            os.sched_setaffinity(0, {report["cpu"]})
        probe = bench.capture(binary, "probe")
        # Never infer SHA-512 availability from model or architecture alone.
        if probe not in ("true", "false"):
            raise ValueError(probe)
        report["arm_sha3_and_sha512"] = probe == "true"
        names = ["current", "portable"] + (["arm"] if probe == "true" else [])
        arms = [*names, "sha2", "OpenSSL"]
        report["arms"] = arms
        source = (bench.ROOT / "lib/hash/sha512.xlls").read_text()
        report["libraries"] = {name: library(work, name, source) for name in names}
        # Detect stale or reused builds even if every digest agrees.
        if len({lib["O3"]["object"] for lib in report["libraries"].values()}) != len(names):
            raise ValueError("duplicate release objects")
        modes = ["check0", "check3"] + ([] if args.check else ["forward", "reverse"])
        # Run correctness-only children before starting either timed process.
        for mode in modes:
            # The pinned parent passes its affinity to the driver at exec.
            if platform.system() == "Linux" and os.sched_getaffinity(0) != {report["cpu"]}:
                raise RuntimeError("CPU binding changed")
            orders = schedule(len(arms))
            # The second launch also reverses mapping order inside the driver.
            if mode == "reverse":
                orders.reverse()
            timing = not mode.startswith("check")
            command = [binary, mode, *([",".join(orders)] if timing else []), *sizes]
            print(mode, arms, flush=True)
            version, flags, *lines = subprocess.check_output(command, cwd=work, input=data).decode().splitlines()
            # All children must resolve the same OpenSSL version and build flags.
            if report.setdefault("openssl", [version, flags]) != [version, flags]:
                raise ValueError("OpenSSL changed")
            # A preflight run cannot supply timing data.
            if timing:
                report["runs"][mode] = samples(lines, arms, mode == "reverse")
            # Check mode emits only the version and compiler metadata.
            elif lines:
                raise ValueError("unexpected preflight measurements")
        # Local validation must never advertise an empty timing report.
        if args.check:
            return
        # Keep preflight and incomplete runs from replacing earlier code evidence.
        for name in names:
            (work / f"{name}.asm").replace(OUT / f"{name}.asm")
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Allow analysis tests to run without native tools.
if __name__ == "__main__":
    main()
