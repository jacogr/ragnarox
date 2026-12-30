#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Diagnose Linux ARM64 verification with the pinned single-process experiment."""

import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib

import bench
from bench import HERE, ROOT, capture
import conformance

BASE = "2769881623404348c5d7c20c56e949fba6581f17"
OUT = ROOT / "build/verification/crypto/arm-trial"
FLAGS = ["--emit=obj", "--clang-arg=-fPIC"]


def extract(work):
    """Read only the scalar sources and reviewed experiment files from the fixed Git object."""
    files = ["vector_trial.py", "test_vector_trial.py", "exports.map", "stages.xlls",
             "oracle/Cargo.toml", "oracle/Cargo.lock", "oracle/src/main.rs", "oracle/src/bench.rs",
             "oracle/src/trial.rs", "oracle/src/stages.rs", "oracle/src/records.rs"]
    paths = [f"verification/crypto/{name}" for name in files]
    # Keep historical arithmetic out of production import roots.
    paths += [f"lib/crypto/ed25519{suffix}.xlls" for suffix in
              ("", "base", "field", "point", "scalar", "vector", "window")]
    # Use a new directory per run. Do not edit the historical sources.
    for path in paths:
        dst = work / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(subprocess.check_output(["git", "show", f"{BASE}:{path}"], cwd=ROOT))
    harness = work / "verification/crypto"
    spec = importlib.util.spec_from_file_location("vector_trial", harness / "vector_trial.py")
    trial = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(trial)
    return harness, trial


def code_counts(name, asm):
    """Count linked ARM instructions and verify selection inside the joint loop."""
    def body(symbol):
        """Isolate a single disassembled function from its neighbors."""
        return asm.split(f"<{symbol}>:", 1)[1].split("\n\n", 1)[0]

    joint = body("point.joint")
    symbols = ["point.joint", "fe.mul", "fe.square"]
    # Require the old default to be completely free of the packed implementation.
    if name == "scalar":
        # Either symbol means the historical default was not selected.
        if "<double4>:" in asm or "<mixed4>:" in asm:
            raise ValueError("unexpected scalar path")
    # The current implementation must use the four-lane loop.
    else:
        # Confirm actual call targets before interpreting kernel instruction counts.
        if joint.count("<double4>") != 1 or joint.count("<mixed4>") != 2:
            raise ValueError("missing vector calls")
        symbols += ["double4", "mixed4", "mul4", "square4"]
    result = {}
    # Record static evidence only. Stack operands include saves and local arrays.
    for symbol in symbols:
        text = body(symbol)
        counts = {op: len(re.findall(rf"\b{op}\b", text))
                  for op in ("umulh", "umull", "umull2", "umlal", "umlal2")}
        counts["stack_operands"] = text.count("[sp")
        result[symbol] = counts
        # Both widening kernels should contain NEON products.
        if symbol in ("mul4", "square4") and not (counts["umull"] + counts["umlal"]):
            raise ValueError(f"{symbol} lacks packed widening")
    return result


def compile_object(source, imports, level, obj):
    """Use one native compiler and default ARM64 target settings for both trees."""
    subprocess.run([ROOT / "tools/native-xllc", "build", source, level, *FLAGS,
                    "-I", f"rx-crypto={imports}", "-I", "rx-hash=lib/hash",
                    "-I", "lib=vendor/xllc-lib/lib", "-I", "llvm=vendor/xllc-bindings/bindings/llvm",
                    "-o", obj], cwd=ROOT, check=True)


def build(work, harness, trial):
    """Authenticate inputs and both shared libraries, then link the common driver."""
    llvm = Path(os.environ["LLVM_BIN"])
    clang = llvm / "clang"
    env = dict(os.environ, RUSTFLAGS="", CARGO_TARGET_DIR=str(work / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    cargo = ["--locked", "--manifest-path", harness / "oracle/Cargo.toml"]
    release = ["--offline", "--release", *cargo]
    subprocess.run(["cargo", "fetch", *cargo], env=env, check=True)
    subprocess.run(["cargo", "build", *release, "--bin", "ragnarox-ed25519-oracle"], env=env, check=True)
    oracle = work / "target/release/ragnarox-ed25519-oracle"
    rfc = work / "rfc8032.txt"
    checks = capture(sys.executable, "-B", HERE / "conformance.py", rfc, oracle)
    print(checks, flush=True)
    examples = conformance.examples(rfc)
    valid = examples + conformance.zebra(oracle)
    rows = [(r, True) for r in valid] + [(r, False) for r in conformance.negatives(examples)]
    libraries = {}
    shim = work / "openssl.o"
    cflags = ["-O3", *shlex.split(capture("pkg-config", "--cflags", "libcrypto"))]
    libs = shlex.split(capture("pkg-config", "--libs", "libcrypto"))
    subprocess.run([clang, *cflags, "-c", HERE / "openssl.c", "-o", shim], check=True)

    def link(binary, objects):
        """Use the archived lockfile and identical release flags for every link."""
        args = [item for obj in objects for item in ("-C", f"link-arg={obj}")]
        subprocess.run(["cargo", "rustc", *release, "--features", "trial", "--bin", binary,
                        "--", *args], env=env, check=True)
        return work / "target/release" / binary

    # Only the crypto module root differs between the two native builds.
    for name, imports in (("scalar", work / "lib/crypto"), ("vector", ROOT / "lib/crypto")):
        # Check both optimization levels against exactly the same expected answers.
        for level in ("-O0", "-O3"):
            obj = work / f"{name}{level}.o"
            lib = work / (f"{name}.so" if level == "-O3" else f"{name}-O0.so")
            compile_object(HERE / "bridge.xlls", imports, level, obj)
            subprocess.run([clang, "-shared", "-Wl,-z,defs", f"-Wl,--version-script={harness / 'exports.map'}",
                            obj, "-o", lib], check=True)
            trial.check_library(lib, rows)
            print(name, level, len(rows), "answers matched", flush=True)
        exports = capture(llvm / "llvm-nm", "--dynamic", "--defined-only", lib)
        # No internal helper can interpose on the other library's functions.
        if [line.split()[-1] for line in exports.splitlines()] != ["rx_ed25519"]:
            raise ValueError(f"unexpected exports from {name}")
        asm = capture(llvm / "llvm-objdump", "-d", lib)
        (OUT / f"{name}.asm").write_text(asm + "\n")
        stages = work / f"{name}-stages.o"
        compile_object(harness / "stages.xlls", imports, "-O3", stages)
        diagnostic = work / f"{name}-stages"
        shutil.copy2(link("stages-ed25519", [stages]), diagnostic)
        libraries[name] = {"object": trial.digest(obj), "library": trial.digest(lib),
                           "exports": exports, "code": code_counts(name, asm),
                           "diagnostic": trial.digest(diagnostic), "checked_per_level": len(rows)}
    # Detect accidental reuse of either the primary object or the staged link.
    for key in ("object", "library", "diagnostic"):
        # Cargo must relink when the diagnostic object changes.
        if libraries["scalar"][key] == libraries["vector"][key]:
            raise ValueError(f"identical {key}")
    driver = link("trial-ed25519", [shim, *libs])
    (OUT / "driver.asm").write_text(capture(llvm / "llvm-nm", "-nC", driver) + "\n")
    lock = harness / "oracle/Cargo.lock"
    packages = tomllib.loads(lock.read_text())["package"]
    return {"commit": capture("git", "rev-parse", "HEAD"), "scalar_base": BASE, "libraries": libraries,
            "xllc": capture(Path(os.environ["XLLC"]).resolve(), "--version"), "native_flags": ["-O3", *FLAGS],
            "clang": capture(clang, "--version").splitlines()[0], "rustc": capture("rustc", "-Vv"),
            "rust_flags": [], "cargo": capture("cargo", "-V"), "driver": trial.digest(driver),
            "cargo_flags": ["--locked", "--offline", "--release", "--features", "trial"],
            "shim_flags": cflags, "libcrypto": libs, "shim_sha256": trial.digest(shim),
            "crates": {p["name"]: p["version"] for p in packages}, "conformance": checks.splitlines()}


def main():
    """Run the pinned four-arm protocol and then diagnose both implementations."""
    # Do not silently substitute another platform or tune the reference backends.
    if sys.platform != "linux" or platform.machine() != "aarch64":
        raise RuntimeError("native Linux ARM64 required")
    os.environ.setdefault("XLLC", str(ROOT / "build/xllc"))
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        harness, trial = extract(work)
        subprocess.run([sys.executable, "-B", "-m", "unittest", "test_vector_trial"], cwd=harness,
                       env=dict(os.environ, PYTHONPATH=str(HERE)), check=True)
        bench.acquire(work)
        bench.prepare(work)
        metadata = build(work, harness, trial)
        host = trial.cpu_info()
        # ARM Linux commonly exposes CPU part and implementer without a model name.
        host["cpu"].pop("Serial", None)
        host["identity"] = bench.cpu_identity()
        host["cpu"].setdefault("model name", host["identity"].get("model name", ["ARM64"])[0])
        runs = trial.measure(work, metadata, host["pinned"])
        report = {"build": metadata, "host": host, "runs": runs, "arms": list(trial.ARMS),
                  "lock_sha256": trial.digest(harness / "oracle/Cargo.lock"),
                  "jam_revision": bench.REVISION, "rfc_sha256": bench.RFC, "warmups": 1, "rounds": 24}
        # Keep the original vector diagnostics schema and record the historical scalar separately.
        for name, key in (("vector", "diagnostics"), ("scalar", "scalar_diagnostics")):
            trial.guard(work, host["pinned"])
            report[key] = trial.diagnostics(capture(work / f"{name}-stages", cwd=work).splitlines())
        lines = ["## Native Linux ARM64", "", bench.cpu_label(host["identity"]), "",
                 metadata["xllc"], "", trial.summary(report), "### Historical scalar diagnostics on full Assurances", "",
                 "| Stage | Scalar µs | Zebra or underlying library µs | Difference µs |", "|---|---:|---:|---:|"]
        # Retain residuals from both separate diagnostic processes.
        for stage, (s, z) in report["scalar_diagnostics"]["median_us"].items():
            lines.append(f"| {stage} | {s:.4f} | {z:.4f} | {s-z:+.4f} |")
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text("\n".join(lines) + "\n")


# Allow offline checks to import the code inspection and extraction helpers.
if __name__ == "__main__":
    main()
