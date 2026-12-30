#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Pair two builds of the unchanged three-way runner on one native Linux CPU."""

import hashlib
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
import tempfile

import bench
from bench import ARMS, GROUPS, HERE, ROOT, capture

OUT = ROOT / "build/verification/crypto/trial"
ORDER = ("scalar", "vector", "vector", "scalar", "vector", "scalar", "scalar", "vector")
DEFINE = "-Ded25519_vector"


def digest(path):
    """Identify the exact objects and lockfile used by this job."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_code(name, asm):
    """Require the selected point path and packed widening products."""
    # The scalar build must exclude the vector helpers altogether.
    if name == "scalar":
        # Either symbol would indicate a contaminated baseline.
        if "<double4>:" in asm or "<mixed4>:" in asm:
            raise ValueError("unexpected vector code")
    # Inspect the candidate object before accepting any timing results.
    elif any(token not in asm for token in ("<double4>:", "<mixed4>:", "vpmuludq", "%ymm")):
        raise ValueError("missing vector arithmetic")


def prepare_builds(work):
    """Link both runners and check both configurations before timing either."""
    builds = {}
    manifest = HERE / "oracle/Cargo.toml"
    compiler = Path(os.environ.get("XLLC", ROOT / "build/xllc")).resolve()
    os.environ["TRIAL_XLLC"] = str(compiler)
    os.environ.pop("CARGO_ENCODED_RUSTFLAGS", None)
    # Use a clean target directory per link and one compiler for both arms.
    for name, tool in (("scalar", compiler), ("vector", HERE / "vector-xllc")):
        folder = work / name
        folder.mkdir()
        os.environ["XLLC"] = str(tool)
        env = bench.build(folder)
        obj = folder / "native.o"
        asm = capture(Path(os.environ["LLVM_BIN"]) / "llvm-objdump", "-dr", obj)
        (OUT / f"{name}.asm").write_text(asm + "\n")
        check_code(name, asm)
        # Record the extra compiler option supplied by the opt-in wrapper.
        if name == "vector":
            env["native_flags"].append(DEFINE)
        env.update(native_sha256=digest(obj), shim_sha256=digest(folder / "openssl.o"))
        builds[name] = env
    # Compare build metadata apart from the two intentional differences.
    expected = dict(builds["scalar"])
    expected["native_flags"] = expected["native_flags"] + [DEFINE]
    expected["native_sha256"] = builds["vector"]["native_sha256"]
    if expected != builds["vector"] or digest(work / "scalar/native.o") == expected["native_sha256"]:
        raise ValueError("unexpected build differences")

    oracle = work / "oracle"
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline",
                    "--manifest-path", manifest, "--target-dir", oracle],
                   env=dict(os.environ, RUSTFLAGS=" ".join(expected["rust_flags"])), check=True)
    # Run the existing independent expected-verdict checks at both optimization levels.
    for name in builds:
        tool = compiler if name == "scalar" else HERE / "vector-xllc"
        builds[name]["conformance"] = subprocess.check_output(
            [sys.executable, "-B", HERE / "conformance.py", work / "rfc8032.txt",
             oracle / "release/ragnarox-ed25519-oracle"],
            env=dict(os.environ, XLLC=str(tool)), text=True).splitlines()
        print(name, builds[name]["conformance"], flush=True)
    return builds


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


def measure(work, builds, cpu):
    """Retain every raw sample from four pairs balanced for first position."""
    runs = []
    openssl = None
    # Alternate ABBA and BAAB without rebuilding or changing the input directory.
    for index, name in enumerate(ORDER, 1):
        # Keep the effective CPU and every ordered input stream fixed.
        if os.sched_getaffinity(0) != {cpu}:
            raise ValueError("trial CPU changed")
        # Recheck the pinned bytes before each independent execution.
        for group, (_, checksum) in GROUPS.items():
            # Fail before the runner opens any altered stream.
            if digest(work / f"{group}.dat") != checksum:
                raise ValueError(f"{group} changed")
        print(f"Run {index} of {len(ORDER)} — {name}", flush=True)
        version, flags, *lines = capture(work / name / "target/release/bench-ed25519",
                                         *GROUPS, cwd=work).splitlines()
        # The system library must be the same throughout the series.
        if openssl is not None and openssl != (version, flags):
            raise ValueError("OpenSSL changed")
        openssl = version, flags
        builds[name].update(openssl=version, openssl_flags=flags)
        runs.append({"build": name, "groups": bench.samples(lines)})
    return runs


def compare(runs):
    """Pair corresponding rounds within each adjacent scalar and vector run."""
    # Require all four pairs in their prescribed order.
    if tuple(run["build"] for run in runs) != ORDER:
        raise ValueError("unbalanced runs")
    result = {}
    # Preserve separate evidence for each authenticated workload.
    for group in GROUPS:
        pairs = []
        # bench.samples has validated each round's order, corpus and call count.
        for i in range(0, len(runs), 2):
            rows = {r["build"]: r["groups"][group]["samples"] for r in runs[i:i + 2]}
            matched = list(zip(rows["vector"], rows["scalar"], strict=True))
            pairs.append({arm: median(v["elapsed_ns"][arm] / s["elapsed_ns"][arm]
                                      for v, s in matched) for arm in ARMS})
        absolute = {name: {arm: median(r["groups"][group]["median_us"][arm]
                                      for r in runs if r["build"] == name) for arm in ARMS}
                    for name in ("scalar", "vector")}
        result[group] = {"median_us": absolute, "pairs": pairs,
                         "median_ratio": {a: median(p[a] for p in pairs) for a in ARMS}}
    return result


def summary(report):
    """Show absolute times, pair variation and reference drift together."""
    host = report["host"]
    lines = ["## Ed25519 scalar and vector trial", "",
             f"{report['builds']['scalar']['commit']} on {host['cpu']['model name']}, CPU {host['pinned']}",
             "", "Median of four run medians in µs per raw verification. S = scalar, V = vector.",
             "Each ratio compares V runs with S runs for the same implementation. "
             "OpenSSL and Zebra ratios measure control drift.", "",
             "| Group | S | V | OpenSSL S | OpenSSL V | Zebra S | Zebra V | V/S | Four pair ratios | OpenSSL drift | Zebra drift |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|"]
    # Include every group even if some controls are noisy or the candidate regresses.
    for name, data in report["comparison"].items():
        times = [f"{data['median_us'][b][a]:.3f}" for a in ARMS for b in ("scalar", "vector")]
        ratios = [f"{data['median_ratio'][a]:.4f}" for a in ARMS]
        pairs = ", ".join(f"{p[ARMS[0]]:.4f}" for p in data["pairs"])
        lines.append("| " + " | ".join([name, *times, ratios[0], pairs, *ratios[1:]]) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Use one checkout, one fixture acquisition and two isolated links."""
    # This trial only measures the project's native x86-64-v3 configuration.
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise RuntimeError("native x86-64 Linux required")
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        bench.acquire(work)
        bench.prepare(work)
        builds = prepare_builds(work)
        host = cpu_info()
        runs = measure(work, builds, host["pinned"])
        report = {"builds": builds, "host": host, "runs": runs, "comparison": compare(runs),
                  "lock_sha256": digest(HERE / "oracle/Cargo.lock"), "jam_revision": bench.REVISION,
                  "rfc_sha256": bench.RFC, "warmups": 1, "rounds": bench.ROUNDS}
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Keep imports free of builds and network access during analysis tests.
if __name__ == "__main__":
    main()
