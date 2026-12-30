#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare two local verifier libraries with one copy of each reference per launch."""

import csv
import ctypes
import hashlib
from itertools import permutations
import json
import os
from pathlib import Path
import platform
import shlex
from statistics import median
import subprocess
import sys
import tempfile
import tomllib

import bench
from bench import GROUPS, HERE, ROOT, capture
import conformance

OUT = ROOT / "build/verification/crypto/trial"
DEFINE = "-Ded25519_vector"
ARMS = "SVOZ"
LIBS = {"S": "scalar", "V": "vector"}
LOADS = ("SV", "VS", "VS", "SV")
RATIOS = ("VS", "SZ", "VZ", "SO", "VO")
STAGES = ("raw", "key", "R", "hash", "reduce", "S", "joint", "finish")


def digest(path):
    """Identify the exact objects and lockfile used by this job."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_code(name, asm):
    """Confirm the linked call path and packed field kernels."""
    joint = asm.split("<point.joint>:", 1)[1].split("\n\n", 1)[0]
    # Neither vector entry may be present in the default library.
    if name == "scalar":
        # Either helper indicates the wrong implementation.
        if "<double4>:" in asm or "<mixed4>:" in asm:
            raise ValueError("unexpected vector code")
        return
    # Require the point loop to call both signed additions and the shared doubling.
    if joint.count("<mixed4>") != 2 or joint.count("<double4>") != 1:
        raise ValueError("missing vector calls")
    # Verify both widening kernels independently of unrelated vector operations.
    for symbol in ("mul4", "square4"):
        body = asm.split(f"<{symbol}>:", 1)[1].split("\n\n", 1)[0]
        # Require a 256-bit multiply in this particular kernel.
        if not any("vpmuludq" in line and "%ymm" in line for line in body.splitlines()):
            raise ValueError(f"{symbol} lacks packed widening")


def check_library(path, rows):
    """Check the final shared object on the independent conformance inventory."""
    fn = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL).rx_ed25519
    fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    fn.restype = ctypes.c_bool
    # Verify rejection cases as well as the RFC and small-order acceptances.
    for (key, sig, msg), answer in rows:
        # Include every byte and length supplied to the public entry point.
        if fn(key, len(key), sig, len(sig), msg, len(msg)) != answer:
            raise ValueError(f"{path.name} failed conformance")


def prepare_builds(work):
    """Build the two private libraries, a single driver and separate diagnostics."""
    llvm = Path(os.environ["LLVM_BIN"])
    clang = llvm / "clang"
    compiler = Path(os.environ.get("XLLC", ROOT / "build/xllc")).resolve()
    cpu, rust = bench.target_flags(platform.machine())
    env = dict(os.environ, XLLC=str(compiler), TRIAL_XLLC=str(compiler),
               RUSTFLAGS=" ".join(rust), CARGO_TARGET_DIR=str(work / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    manifest = HERE / "oracle/Cargo.toml"
    cargo = ["--locked", "--manifest-path", manifest]
    release = ["--offline", "--release", *cargo]
    subprocess.run(["cargo", "fetch", *cargo], env=env, check=True)
    subprocess.run(["cargo", "build", *release, "--bin", "ragnarox-ed25519-oracle"], env=env, check=True)
    oracle = work / "target/release/ragnarox-ed25519-oracle"
    rfc = work / "rfc8032.txt"
    examples = conformance.examples(rfc)
    valid = examples + conformance.zebra(oracle)
    rows = [(r, True) for r in valid] + [(r, False) for r in conformance.negatives(examples)]
    flags = ["-O3", "--emit=obj", "--clang-arg=-fPIC"]
    libraries = {}
    # Start from identical inputs and change only the vector define.
    for name in LIBS.values():
        tool = compiler if name == "scalar" else HERE / "vector-xllc"
        settings = dict(env, XLLC=str(tool))
        checks = subprocess.check_output([sys.executable, "-B", HERE / "conformance.py", rfc, oracle],
                                         env=settings, text=True).splitlines()
        print(name, checks, flush=True)
        obj = work / f"{name}.o"
        lib = work / f"{name}.so"
        subprocess.run([ROOT / "tools/native-xllc", "build", HERE / "bridge.xlls", *flags, "-o", obj],
                       env=settings, check=True)
        subprocess.run([clang, "-shared", "-Wl,-z,defs", f"-Wl,--version-script={HERE / 'exports.map'}",
                        obj, "-o", lib], check=True)
        exports = capture(llvm / "llvm-nm", "--dynamic", "--defined-only", lib)
        # Prevent any interposition of internal routines between implementations.
        if [line.split()[-1] for line in exports.splitlines()] != ["rx_ed25519"]:
            raise ValueError(f"unexpected exports from {name}")
        asm = capture(llvm / "llvm-objdump", "-d", lib)
        (OUT / f"{name}.asm").write_text(asm + "\n")
        check_code(name, asm)
        check_library(lib, rows)
        libraries[name] = {"object": digest(obj), "library": digest(lib), "exports": exports,
                           "conformance": checks, "define": DEFINE if name == "vector" else None}

    # Both implementations must come from distinct native objects.
    if libraries["scalar"]["object"] == libraries["vector"]["object"]:
        raise ValueError("identical verifier objects")
    shim = work / "openssl.o"
    cflags = ["-O3", *cpu, *shlex.split(capture("pkg-config", "--cflags", "libcrypto"))]
    libs = shlex.split(capture("pkg-config", "--libs", "libcrypto"))
    subprocess.run([clang, *cflags, "-c", HERE / "openssl.c", "-o", shim], check=True)
    stages = work / "stages.o"
    subprocess.run([ROOT / "tools/native-xllc", "build", HERE / "stages.xlls", *flags, DEFINE,
                    "-o", stages], env=env, check=True)
    # Only the diagnostic executable links an implementation directly.
    for binary, objects in (("trial-ed25519", [shim, *libs]), ("stages-ed25519", [stages])):
        link = [part for obj in objects for part in ("-C", f"link-arg={obj}")]
        subprocess.run(["cargo", "rustc", *release, "--features", "trial", "--bin", binary,
                        "--", *link], env=env, check=True)
        path = work / "target/release" / binary
        (OUT / f"{binary}.asm").write_text(capture(llvm / "llvm-nm", "-nC", path) + "\n")
    packages = tomllib.loads(manifest.with_name("Cargo.lock").read_text())["package"]
    return {"commit": capture("git", "rev-parse", "HEAD"), "libraries": libraries,
            "xllc": capture(compiler, "--version"), "clang": capture(clang, "--version").splitlines()[0],
            "native_flags": flags + [f"--clang-arg={arg}" for arg in cpu],
            "rustc": capture("rustc", "-Vv"), "rust_flags": rust, "cargo": capture("cargo", "-V"),
            "cargo_flags": ["--locked", "--offline", "--release", "--features", "trial"],
            "shim_flags": cflags, "libcrypto": libs, "shim_sha256": digest(shim),
            "crates": {p["name"]: p["version"] for p in packages},
            "driver": digest(work / "target/release/trial-ed25519"),
            "diagnostic": digest(work / "target/release/stages-ed25519")}


def cpu_info():
    """Record the CPU available to this process and pin all subsequent children."""
    allowed = sorted(os.sched_getaffinity(0))
    cpu = allowed[0]
    os.sched_setaffinity(0, {cpu})
    blocks = Path("/proc/cpuinfo").read_text().strip().split("\n\n")
    records = [dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
               for block in blocks]
    info = [{k.strip(): v.strip() for k, v in record.items()} for record in records]
    selected = next(record for record in info if int(record["processor"]) == cpu)
    quota = Path("/sys/fs/cgroup/cpu.max")
    return {"allowed": allowed, "pinned": cpu, "cpu": selected, "lscpu": capture("lscpu"),
            "kernel": capture("uname", "-a"), "image": os.environ.get("ImageVersion"),
            "cpu_max": quota.read_text().strip() if quota.exists() else None}


def schedule(launch):
    """Relabel a balanced four-order block to cover all 24 permutations."""
    blocks = []
    # Within each block every arm occupies each position and follows each other arm once.
    for tail in permutations("VOZ"):
        labels = ("S", *tail)
        blocks.append(["".join(labels[(i + shift) % 4] for i in (0, 1, 3, 2)) for shift in range(4)])
    return [order for block in blocks[launch:] + blocks[:launch] for order in block]


def samples(lines, names, orders):
    """Check all rounds in order and retain matched times, ratios and control strata."""
    reader = csv.reader(lines)
    result = {}
    # Missing groups, shortened passes and reordered executions invalidate the run.
    for name in names:
        count, checksum = GROUPS[name]
        calls = ((359 + count) // count) * count
        rows = []
        # Every order must be a complete raw four-way comparison.
        for number, order in enumerate(orders, 1):
            line = next(reader, [])
            # Match the exact schedule and pass count before reading timings.
            if line[:5] != [name, str(count), str(number), str(calls), order] or len(line) != 9:
                raise ValueError(f"{name} incomplete round {number}")
            ns = dict(zip(ARMS, map(int, line[5:]), strict=True))
            # Zero durations indicate skipped or unmeasurable arms.
            if min(ns.values()) <= 0:
                raise ValueError("invalid elapsed time")
            rows.append({"order": order, "elapsed_ns": ns,
                         "ratios": {a + b: ns[a] / ns[b] for a, b in RATIOS}})
        controls = {}
        # Check both position and immediate predecessor effects on the stock references.
        for arm in "OZ":
            by_position = {i: [] for i in range(4)}
            by_previous = {a: [] for a in "-" + ARMS.replace(arm, "")}
            # Keep first positions separate from within-round transitions.
            for row in rows:
                order = row["order"]
                pos = order.index(arm)
                us = row["elapsed_ns"][arm] / calls / 1000
                by_position[pos].append(us)
                by_previous[order[pos - 1] if pos else "-"].append(us)
            controls[arm] = {"position_us": {k: median(v) for k, v in by_position.items()},
                             "previous_us": {k: median(v) for k, v in by_previous.items()}}
        result[name] = {"count": count, "sha256": checksum, "calls": calls, "samples": rows,
                        "median_us": {a: median(r["elapsed_ns"][a] / calls / 1000 for r in rows) for a in ARMS},
                        "ratios": {k: median(r["ratios"][k] for r in rows) for k in RATIOS},
                        "controls": controls}
    # Reject extra groups or duplicated rounds as well.
    if next(reader, None) is not None:
        raise ValueError("extra trial output")
    return result


def guard(work, cpu):
    """Reject changed input streams or affinity before each child."""
    # The driver inherits this CPU mask.
    if os.sched_getaffinity(0) != {cpu}:
        raise ValueError("trial CPU changed")
    # Verify the exact data passed to all four arms.
    for group, (_, checksum) in GROUPS.items():
        # A changed stream invalidates the entire matched comparison.
        if digest(work / f"{group}.dat") != checksum:
            raise ValueError(f"{group} changed")


def measure(work, build, cpu):
    """Launch the identical binary four times, reversing library order and workloads."""
    runs = []
    binary = work / "target/release/trial-ed25519"
    # Balance which library is mapped first and rotate the starting schedule block.
    for launch, load in enumerate(LOADS):
        guard(work, cpu)
        orders = schedule(launch)
        names = list(GROUPS)[::1 if launch % 2 == 0 else -1]
        print(f"Launch {launch + 1} of four, load order {load}", flush=True)
        a, b, version, flags, *lines = capture(binary, load, ",".join(orders), *names, cwd=work).splitlines()
        offsets = {}
        # Match each independently resolved pointer offset to its ELF symbol table.
        for arm, line in zip(load, (a, b), strict=True):
            tag, path, offset = line.split(",")
            name = LIBS[arm]
            expected = int(build["libraries"][name]["exports"].split()[0], 16)
            # Reject a wrong handle or an unexpected exported function address.
            if tag != "loaded" or path != f"./{name}.so" or int(offset) != expected:
                raise ValueError(f"wrong provider for {name}")
            offsets[name] = expected
        # The same system OpenSSL must serve every launch.
        if build.setdefault("openssl", [version, flags]) != [version, flags]:
            raise ValueError("OpenSSL changed")
        runs.append({"load": load, "offsets": offsets, "groups": samples(lines, names, orders)})
    return runs


def diagnostics(lines):
    """Keep the separate raw diagnostic baseline and all paired stage measurements."""
    count = GROUPS["assurances-full"][0]
    reader = csv.reader(lines)
    data = {stage: [] for stage in STAGES}
    # Require twelve measured pairs for every stage in the stated round order.
    for number in range(1, 13):
        # Each round must include the complete stage inventory.
        for stage in STAGES:
            line = next(reader, [])
            # Match the expected label, round and authenticated group size.
            if line[:3] != [stage, str(number), str(count)] or len(line) != 5:
                raise ValueError(f"missing stage {stage}")
            pair = list(map(int, line[3:]))
            # Both implementations must have a positive elapsed time.
            if min(pair) <= 0:
                raise ValueError("invalid stage time")
            data[stage].append(pair)
    # Duplicate samples would bias the stage medians.
    if next(reader, None) is not None:
        raise ValueError("extra stage output")
    times = {key: [median(col) / count / 1000 for col in zip(*values)] for key, values in data.items()}
    # Preserve unaccounted overhead instead of assigning it to a measured stage.
    times["residual"] = [times["raw"][i] - sum(times[k][i] for k in STAGES[1:]) for i in range(2)]
    return {"count": count, "samples_ns": data, "median_us": times}


def summary(report):
    """Show absolute times, matched ratios, launch drift and diagnostic residuals."""
    host = report["host"]
    lines = ["## Ed25519 single-process comparison", "",
             f"{report['build']['commit']} on {host['cpu']['model name']}, CPU {host['pinned']}",
             "", "Median of four launch medians in µs per raw verification. Ratios pair the same round.",
             "S = scalar, V = vector, O = OpenSSL, Z = Zebra.", "",
             "| Group | S | V | O | Z | V/S | S/Z | V/Z | S/O | V/O | V/S by launch |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    controls = []
    # Show each launch separately to expose process effects on both references.
    for name in GROUPS:
        groups = [run["groups"][name] for run in report["runs"]]
        times = [f"{median(g['median_us'][a] for g in groups):.3f}" for a in ARMS]
        ratios = [f"{median(g['ratios'][k] for g in groups):.4f}" for k in RATIOS]
        pairs = ", ".join(f"{g['ratios']['VS']:.4f}" for g in groups)
        lines.append("| " + " | ".join([name, *times, *ratios, pairs]) + " |")
        refs = [", ".join(f"{g['median_us'][a]:.3f}" for g in groups) for a in "OZ"]
        controls.append("| " + " | ".join([name, *refs]) + " |")
    lines += ["", "| Group | OpenSSL by launch (µs) | Zebra by launch (µs) |", "|---|---|---|", *controls,
              "", "### Separate full Assurances diagnostics", "",
              "Standalone stages use prepared intermediates and include wrapper and memory costs. "
              "Their sum can differ from raw verification. Residual = diagnostic raw minus stage sum.",
              "", "| Stage | Vector µs | Zebra or underlying library µs | Difference µs |", "|---|---:|---:|---:|"]
    # Leave negative deltas and residuals visible.
    for stage, (v, z) in report["diagnostics"]["median_us"].items():
        lines.append(f"| {stage} | {v:.4f} | {z:.4f} | {v-z:+.4f} |")
    return "\n".join(lines) + "\n"


def main():
    """Finish primary measurements before launching the diagnostic process."""
    # This trial only measures the project's native x86-64-v3 configuration.
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise RuntimeError("native x86-64 Linux required")
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        bench.acquire(work)
        bench.prepare(work)
        build = prepare_builds(work)
        host = cpu_info()
        runs = measure(work, build, host["pinned"])
        report = {"build": build, "host": host, "runs": runs, "arms": list(ARMS),
                  "lock_sha256": digest(HERE / "oracle/Cargo.lock"), "jam_revision": bench.REVISION,
                  "rfc_sha256": bench.RFC, "warmups": 1, "rounds": 24}
        guard(work, host["pinned"])
        lines = capture(work / "target/release/stages-ed25519", cwd=work).splitlines()
        report["diagnostics"] = diagnostics(lines)
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Keep imports free of builds and network access during analysis tests.
if __name__ == "__main__":
    main()
