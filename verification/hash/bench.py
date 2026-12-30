#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build and validate a single-process BLAKE2b-256 comparison."""

import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
from statistics import median
import subprocess
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "build/verification/hash/blake2b"
SIZES = (0, 1, 32, 36, 64, 127, 128, 129, 255, 256, 257, 407, 439, 471, 1024, 1868, 4096, 49635, 65536)
ARMS = ("Ragnaröx", "blake2b_simd", "libsodium")
BLOCK = ("012", "120", "201", "210", "102", "021")
ORDERS = BLOCK + BLOCK[::-1]


def capture(*args):
    """Read successful tool output in the repository root."""
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def targets(machine):
    """Use the project's normal native target settings for both compilers."""
    # The native wrapper already adds these Clang arguments on x86-64.
    if machine == "x86_64":
        return ["-march=x86-64-v3", "-mtune=generic"], ["-C", "target-cpu=x86-64-v3"]
    # Leave ARM64 on compiler defaults.
    if machine in ("arm64", "aarch64"):
        return [], []
    raise ValueError(f"unsupported architecture {machine}")


def host():
    """Record the machine, available CPU features and inherited affinity."""
    data = {"platform": platform.platform(), "architecture": platform.machine(),
            "image": os.environ.get("ImageVersion")}
    # Linux ARM64 can expose implementer and part without a model name.
    if platform.system() == "Linux":
        data["lscpu"] = capture("lscpu")
        data["affinity"] = sorted(os.sched_getaffinity(0))
        keys = {"model name", "CPU implementer", "CPU part", "CPU revision", "CPU variant"}
        data["identity"] = sorted({line.replace("\t", "") for line in Path("/proc/cpuinfo").read_text().splitlines()
                                   if line.partition(":")[0].strip() in keys})
    # Local Darwin runs identify the Apple or Intel model through sysctl.
    else:
        # Query the model when local permissions allow it.
        try:
            data["identity"] = [capture("sysctl", "-n", "machdep.cpu.brand_string")]
        # Sandboxed Darwin may expose only the architecture.
        except (OSError, subprocess.CalledProcessError):
            data["identity"] = [platform.machine()]
    return data


def build(work, *, source=HERE, library="libsodium", runner="bench-blake2b"):
    """Isolate Cargo output so a previous native object cannot survive a rebuild."""
    cpu, rust = targets(platform.machine())
    flags = ["-O3", "--emit=obj", "--clang-arg=-fPIC"]
    obj = work / "bridge.o"
    subprocess.run([ROOT / "tools/native-xllc", "build", source / "bridge.xlls", *flags, "-o", obj],
                   cwd=ROOT, check=True)
    libs = shlex.split(capture("pkg-config", "--libs", library))
    env = dict(os.environ, RUSTFLAGS=" ".join(rust), CARGO_TARGET_DIR=str(work / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    manifest = ["--locked", "--manifest-path", source / "Cargo.toml"]
    subprocess.run(["cargo", "fetch", *manifest], env=env, check=True)
    link = [part for arg in (obj, *libs) for part in ("-C", f"link-arg={arg}")]
    subprocess.run(["cargo", "rustc", *manifest, "--offline", "--release", "--", *link], env=env, check=True)
    binary = work / "target/release" / runner
    lock = source / "Cargo.lock"
    packages = tomllib.loads(lock.read_text())["package"]
    return binary, {"commit": capture("git", "rev-parse", "HEAD"),
                    "xllc_lib": capture("git", "-C", "vendor/xllc-lib", "rev-parse", "HEAD"),
                    "xllc": capture(Path(os.environ.get("XLLC", ROOT / "build/xllc")).resolve(), "--version"),
                    "clang": capture(os.environ.get("CLANG") or Path(os.environ.get("LLVM_BIN", "")) / "clang",
                                     "--version").splitlines()[0],
                    "native_flags": flags + [f"--clang-arg={arg}" for arg in cpu],
                    "rustc": capture("rustc", "-Vv"), "rust_flags": rust, "cargo": capture("cargo", "-V"),
                    "cargo_flags": ["--locked", "--offline", "--release"], "link": libs,
                    "crates": {p["name"]: p["version"] for p in packages},
                    "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
                    "object_sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
                    "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}


def calls(size):
    """Target about 16K compression blocks per pass, counting the empty block."""
    return 16384 // max(1, (size + 127) // 128)


def inventory():
    """Supply independent expected digests and deterministic binary messages."""
    message = hashlib.shake_256(b"ragnarox/blake2b-256/v1").digest(max(SIZES))
    return b"".join(hashlib.blake2b(message[:n], digest_size=32).digest() + message[:n] for n in SIZES)


def samples(lines, arms=ARMS, *, sizes=None, passes=calls):
    """Validate every order, count and time before calculating paired ratios."""
    # Each order indexes three distinct implementations.
    if len(arms) != 3 or len(set(arms)) != 3:
        raise ValueError("three distinct arm names required")
    reader = csv.reader(lines)
    results = []
    # Keep alignment cases distinct even when the message is empty.
    for size in SIZES if sizes is None else sizes:
        count = passes(size)
        # Each pair uses identical bytes at both offsets.
        for offset in (0, 1):
            rows = []
            # Require all balanced passes in sequence and preserve raw nanoseconds.
            for number, order in enumerate(ORDERS, 1):
                line = next(reader, [])
                # Fail closed on a changed case, skipped pass or malformed duration list.
                if len(line) != 8 or line[:5] != [str(size), str(offset), str(number), str(count), order]:
                    raise ValueError(f"unexpected round {number} for {size}+{offset}")
                elapsed = dict(zip(arms, map(int, line[5:]), strict=True))
                # Zero durations indicate skipped or unmeasurable work.
                if min(elapsed.values()) <= 0:
                    raise ValueError("invalid elapsed time")
                rows.append({"order": order, "elapsed_ns": elapsed})
            times = {a: median(row["elapsed_ns"][a] / count for row in rows) for a in arms}
            rates = {a: size * 1e9 / (2**20 * times[a]) for a in arms}
            ratios = {a: median(row["elapsed_ns"][arms[0]] / row["elapsed_ns"][a] for row in rows)
                      for a in arms[1:]}
            results.append({"bytes": size, "offset": offset, "calls": count, "samples": rows,
                            "median_ns": times, "mib_per_second": rates, "median_ragnarox_over": ratios})
    # A duplicated measurement is an error even at the end of the stream.
    if next(reader, None) is not None:
        raise ValueError("extra benchmark output")
    return results


def summary(report):
    """Report one-shot latency and payload throughput by size and offset."""
    build = report["build"]
    lines = ["## BLAKE2b-256", "", ", ".join(report["host"]["identity"]), "",
             "R = Ragnaröx, B = blake2b_simd, S = libsodium. Each cell shows ns/hash and MiB/s.",
             "Ratios below one favor Ragnaröx. Offsets are relative to a 64-byte boundary.", "",
             "| Bytes | Offset | Calls/pass | R | B | S | R/B | R/S |", "|---:|---:|---:|---:|---:|---:|---:|---:|"]
    # The denominator of each ratio comes from the same measured round.
    for group in report["groups"]:
        cells = [f"{group['median_ns'][a]:.1f} / {group['mib_per_second'][a]:.1f}" for a in ARMS]
        cells += [f"{group['median_ragnarox_over'][a]:.3f}×" for a in ARMS[1:]]
        lines.append(f"| {group['bytes']} | {group['offset']} | {group['calls']} | " + " | ".join(cells) + " |")
    lines += ["", "All digests matched Python hashlib before timing.", "", "~~~text", build["commit"],
              build["xllc"] + " " + " ".join(build["native_flags"]), build["clang"],
              build["rustc"].splitlines()[0] + " " + (" ".join(build["rust_flags"]) or "(default CPU)"),
              f"blake2b_simd {build['crates']['blake2b_simd']}, libsodium {build['libsodium']}", "~~~", ""]
    return "\n".join(lines)


def main():
    """Publish only a complete validated run and keep binaries temporary."""
    OUT.mkdir(parents=True, exist_ok=True)
    data = inventory()
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        binary, metadata = build(Path(directory))
        machine = host()
        args = [f"{size}:{calls(size)}" for size in SIZES]
        version, *lines = subprocess.check_output([binary, *args], input=data).decode().splitlines()
        metadata["libsodium"] = version
        report = {"build": metadata, "host": machine, "arms": ARMS, "warmups": 1, "rounds": len(ORDERS),
                  "inventory_sha256": hashlib.sha256(data).hexdigest(), "groups": samples(lines)}
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Keep the offline analysis tests independent of native builds.
if __name__ == "__main__":
    main()
