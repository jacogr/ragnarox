#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build and measure the three raw Ed25519 verifiers on one native host."""

import csv
import json
import os
from pathlib import Path
import platform
import shlex
import statistics
import subprocess
import tempfile
import tomllib

from conformance import RFC
from inputs import GROUPS, REVISION, acquire, prepare

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "build/verification/crypto/performance"
ARMS = ("Ragnaröx", "OpenSSL", "ed25519-zebra")
ORDERS = ("012", "120", "201", "210", "102", "021")
ROUNDS = 12


def capture(*args, cwd=ROOT):
    """Collect tool metadata or runner output only after a successful exit."""
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def cpu_identity():
    """Identify Linux CPUs by model and ARM part without collecting serial numbers."""
    fields = {}
    # Use processor records even when lscpu reports only a generic architecture.
    if platform.system() == "Linux":
        allowed = {"model name", "CPU implementer", "CPU architecture", "CPU variant",
                   "CPU part", "CPU revision", "vendor_id", "cpu family", "model", "stepping"}
        # Prefer kernel identifiers when the host exposes procfs.
        try:
            records = Path("/proc/cpuinfo").read_text()
        # Restricted containers can still report a model through lscpu.
        except OSError:
            records = ""
        # Preserve each distinct value on hosts with heterogeneous CPUs.
        for line in records.splitlines():
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            # Ignore unrelated fields and repeated entries.
            if key in allowed and value and value not in fields.setdefault(key, []):
                fields[key].append(value)
        # Some ARM hosts name the core only in the util-linux model description.
        if "model name" not in fields:
            # Ask util-linux to identify cores missing a kernel model name.
            try:
                description = capture("lscpu")
            # Minimal hosts may lack lscpu. Keep kernel fields or fall back to architecture.
            except (OSError, subprocess.CalledProcessError):
                description = ""
            # Only the model label supplements the kernel fields.
            for line in description.splitlines():
                key, _, value = line.partition(":")
                # Ignore blank model names.
                if key.strip() == "Model name" and value.strip():
                    fields["model name"] = [value.strip()]
                    break
    return fields or {"architecture": [platform.machine()]}


def cpu_label(fields):
    """Render the CPU identity consistently in both reports."""
    return ", ".join(f"{key}={'/'.join(values)}" for key, values in fields.items())


def target_flags(machine):
    """Match tools/native-xllc on x86-64. ARM64 uses compiler defaults."""
    # Use the same ISA floor for the native wrapper, C shim and Rust dependencies.
    if machine == "x86_64":
        return ["-march=x86-64-v3", "-mtune=generic"], ["-C", "target-cpu=x86-64-v3"]
    # Accept both host spellings without overriding ARM64 compiler defaults.
    if machine in ("arm64", "aarch64"):
        return [], []
    raise ValueError(f"unsupported benchmark host: {machine}")


def build(folder):
    """Use a fresh target so Cargo cannot reuse a link with an earlier native object."""
    xllc = Path(os.environ.get("XLLC", ROOT / "build/xllc")).resolve()
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    cpu, rust = target_flags(platform.machine())
    cflags = ["-O3", *cpu, *shlex.split(capture("pkg-config", "--cflags", "libcrypto"))]
    libs = shlex.split(capture("pkg-config", "--libs", "libcrypto"))
    native = folder / "native.o"
    shim = folder / "openssl.o"
    native_flags = ["-O3", "--emit=obj", "--clang-arg=-fPIC"]
    subprocess.run([ROOT / "tools/native-xllc", "build", HERE / "bridge.xlls", *native_flags, "-o", native],
                   cwd=ROOT, env=dict(os.environ, XLLC=str(xllc)), check=True)
    subprocess.run([clang, *cflags, "-c", HERE / "openssl.c", "-o", shim], check=True)

    manifest = HERE / "oracle/Cargo.toml"
    cargo = ["--locked", "--manifest-path", manifest]
    subprocess.run(["cargo", "fetch", *cargo], check=True)
    flags = ["--release", "--offline", "--features", "benchmark", "--bin", "bench-ed25519"]
    link = [part for arg in (native, shim, *libs) for part in ("-C", f"link-arg={arg}")]
    # Supply the target to Cargo so the locked dependencies get it too.
    env = dict(os.environ, RUSTFLAGS=" ".join(rust), CARGO_TARGET_DIR=str(folder / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    subprocess.run(["cargo", "rustc", *cargo, *flags, "--", *link], check=True, env=env)
    packages = tomllib.loads(manifest.with_name("Cargo.lock").read_text())["package"]
    return {
        "commit": capture("git", "rev-parse", "HEAD"),
        "xllc_lib": capture("git", "-C", "vendor/xllc-lib", "rev-parse", "HEAD"),
        "architecture": platform.machine(),
        "platform": platform.platform(),
        "cpu": cpu_identity(),
        "xllc": capture(xllc, "--version"),
        # The native wrapper appends these arguments for x86_64:build.
        "native_flags": native_flags + ["--clang-arg=" + flag for flag in cpu],
        "rustc": capture("rustc", "-Vv"),
        "cargo": capture("cargo", "-V"),
        "cargo_flags": ["--locked", *flags],
        "rust_flags": rust,
        "clang": capture(clang, "--version").splitlines()[0],
        "shim_flags": cflags,
        "libraries": libs,
        "crates": {p["name"]: p["version"] for p in packages
                   if p["name"] in ("ed25519-zebra", "curve25519-dalek", "sha2")},
    }


def samples(lines):
    """Require one complete balanced series for each authenticated group."""
    groups = {name: [] for name in GROUPS}
    # Keep round order so a missing or duplicated sample cannot shift the schedule.
    for name, count, number, calls, order, *elapsed in csv.reader(lines):
        rows = groups[name]
        n = GROUPS[name][0]
        # Check corpus coverage, balanced order and positive elapsed time in each arm.
        if (int(count) != n or int(calls) != ((359 + n) // n) * n
                or int(number) != len(rows) + 1 or order != ORDERS[int(number) % 6]
                or len(elapsed) != 3 or min(map(int, elapsed)) <= 0):
            raise ValueError(f"{name}: invalid measurement in round {number}")
        rows.append({"round": int(number), "order": [ARMS[int(i)] for i in order],
                     "elapsed_ns": dict(zip(ARMS, map(int, elapsed))), "calls": int(calls)})
    result = {}
    # Aggregate by expected group so an entirely absent workload also fails.
    for name, rows in groups.items():
        # Require two complete cycles through all six execution orders.
        if len(rows) != ROUNDS:
            raise ValueError(f"{name}: expected {ROUNDS} measured rounds")
        medians = {arm: statistics.median(r["elapsed_ns"][arm] / r["calls"] / 1000 for r in rows)
                   for arm in ARMS}
        ratios = {arm: statistics.median(r["elapsed_ns"][ARMS[0]] / r["elapsed_ns"][arm] for r in rows)
                  for arm in ARMS[1:]}
        result[name] = {"inputs": GROUPS[name][0], "sha256": GROUPS[name][1], "samples": rows,
                        "median_us": medians, "median_ragnarox_over": ratios}
    return result


def summary(report):
    """Render the validated JSON results as the native job summary."""
    env = report["build"]
    lines = [
        f"## Single-signature Ed25519 verification on {env['architecture']}",
        "",
        "Raw keys including preparation, median µs per call. Ratios are median paired times.",
        "One warmup excluded, 12 measured rounds. Shared runners can be noisy.",
        "",
        "| Valid inputs | Rows | Calls/round | Ragnaröx | OpenSSL | ed25519-zebra | Ragnaröx / OpenSSL | Ragnaröx / Zebra |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    # Show each workload separately so large groups do not dominate the report.
    for name, group in report["groups"].items():
        times = " | ".join(f"{group['median_us'][a]:.3f}" for a in ARMS)
        ratios = " | ".join(f"{group['median_ragnarox_over'][a]:.3f}×" for a in ARMS[1:])
        lines.append(f"| {name} | {group['inputs']} | {group['samples'][0]['calls']} | {times} | {ratios} |")
    lines += ["", "All three arms accepted every row before timing. ZIP 215 conformance is separate.",
              "", "~~~text", env["commit"], cpu_label(env["cpu"]), env["xllc"] + " " + " ".join(env["native_flags"]),
              "System " + env["openssl"], env["openssl_flags"],
              "C wrapper: " + env["clang"] + " " + " ".join(env["shim_flags"]),
              env["rustc"].splitlines()[0] + " " + (" ".join(env["rust_flags"]) or "(default CPU)"),
              env["cargo"] + " " + " ".join(env["cargo_flags"]),
              ", ".join(f"{k} {v}" for k, v in env["crates"].items()), "~~~", ""]
    return "\n".join(lines)


def main():
    """Build from fresh inputs and publish only a complete measurement series."""
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as work:
        folder = Path(work)
        acquire(folder)
        prepare(folder)
        env = build(folder)
        binary = folder / "target/release/bench-ed25519"
        version, flags, *lines = capture(binary, *GROUPS, cwd=folder).splitlines()
        env.update(openssl=version, openssl_flags=flags)
        report = {"build": env, "jam_revision": REVISION, "rfc_sha256": RFC,
                  "warmups": 1, "rounds": ROUNDS, "mode": "single raw key", "groups": samples(lines)}
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Allow validation tests to import the parser without running the benchmark.
if __name__ == "__main__":
    main()
