#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare complete contiguous and three-span SHA-512 digests on the same bytes."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import bench

OUT = bench.ROOT / "build/verification/hash/sha512"
SIZES = (0, 1, 32, 63, 64, 65, 66, 105, 107, 109, 111, 112, 113, 127, 128, 129,
         239, 240, 241, 255, 256, 257, 1024, 1087, 4096, 65536)
PARTS = tuple(size for size in SIZES if size >= 64)
ARMS = ("Ragnaröx", "sha2", "OpenSSL")


def compression(assembly):
    """Identify the compiled code independently of host features and requested flags."""
    ops = ("sha512h", "sha512h2", "sha512su0", "sha512su1")
    counts = {op: len(re.findall(rf"\s{op}\b", assembly)) for op in ops}
    # A partial opcode inventory cannot identify the measured implementation.
    if any(counts.values()) and not all(counts.values()):
        raise ValueError(f"incomplete ARM SHA-512 instruction set {counts}")
    return {"path": "arm-sha512" if all(counts.values()) else "portable", "instructions": counts}


def calls(size):
    """Include the mandatory padding byte and 16-byte length in the block count."""
    return 16384 // ((size + 17 + 127) // 128)


def inventory():
    """Use the same Python digest for both input shapes and alignments."""
    message = hashlib.shake_256(b"ragnarox/sha512/v1").digest(max(SIZES))
    return b"".join(hashlib.sha512(message[:n]).digest() + message[:n] for n in SIZES)


def samples(lines):
    """Validate shape order before handing each stream to the common round checker."""
    streams = {1: [], 3: []}
    rows = iter(lines)
    # A three-span case always follows its contiguous counterpart at the same offset.
    for size in SIZES:
        # Keep the two alignments in driver order.
        for _ in (0, 1):
            # Two fixed-width prefixes require at least 64 bytes.
            for shape in ((1, 3) if size >= 64 else (1,)):
                # Every shape must have a complete independent permutation series.
                for _ in bench.ORDERS:
                    tag, _, row = next(rows, "").partition(",")
                    # Reject a missing, duplicated or mislabeled shape.
                    if tag != str(shape):
                        raise ValueError(f"expected {shape} span(s) for {size} bytes")
                    streams[shape].append(row)
    # Reject unexpected trailing data before calculating either table.
    if next(rows, None) is not None:
        raise ValueError("extra SHA-512 output")
    return {"single": bench.samples(streams[1], ARMS, sizes=SIZES, passes=calls),
            "parts": bench.samples(streams[3], ARMS, sizes=PARTS, passes=calls)}


def summary(report):
    """Keep contiguous and segmented timings in separate tables."""
    build = report["build"]
    lines = ["## SHA-512", "", ", ".join(report["host"]["identity"]), "",
             f"Ragnaröx compression: {build['compression']['path']}", "",
             "R = Ragnaröx, S = Rust sha2, O = OpenSSL. Each cell shows ns/hash and MiB/s.",
             "Ratios below one favor Ragnaröx. Offsets are relative to a 64-byte boundary."]
    # Report total input lengths for direct comparison across both tables.
    for key, title in (("single", "Contiguous input"), ("parts", "Three spans (32, 32, remainder)")):
        lines += ["", f"### {title}", "", "| Bytes | Offset | Calls/pass | R | S | O | R/S | R/O |",
                  "|---:|---:|---:|---:|---:|---:|---:|---:|"]
        # Retain short, empty and unaligned cases individually.
        for group in report["groups"][key]:
            cells = [f"{group['median_ns'][a]:.1f} / {group['mib_per_second'][a]:.1f}" for a in ARMS]
            cells += [f"{group['median_ragnarox_over'][a]:.3f}×" for a in ARMS[1:]]
            lines.append(f"| {group['bytes']} | {group['offset']} | {group['calls']} | " + " | ".join(cells) + " |")
    lines += ["", "All digests matched Python hashlib before timing.", "", "~~~text", build["commit"],
              build["xllc"] + " " + " ".join(build["native_flags"]), build["clang"],
              build["rustc"].splitlines()[0] + " " + (" ".join(build["rust_flags"]) or "(default CPU)"),
              f"sha2 {build['crates']['sha2']}", build["openssl"], build["openssl_flags"], "~~~", ""]
    return "\n".join(lines)


def main():
    """Use a separate locked Cargo project and temporary binary for SHA-512."""
    OUT.mkdir(parents=True, exist_ok=True)
    data = inventory()
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        binary, metadata = bench.build(Path(directory), source=bench.HERE / "sha512",
                                       library="libcrypto", runner="bench-sha512")
        llvm = os.environ.get("LLVM_BIN")
        objdump = Path(llvm) / "llvm-objdump" if llvm else "objdump"
        assembly = bench.capture(objdump, "-d", Path(directory) / "bridge.o")
        metadata["compression"] = compression(assembly)
        # Report the wrapper's private selector only when the object confirms it.
        if metadata["compression"]["path"] == "arm-sha512":
            metadata["native_flags"].append("-Dsha512_arm")
        machine = bench.host()
        args = [f"{size}:{calls(size)}" for size in SIZES]
        version, flags, *lines = subprocess.check_output([binary, *args], input=data).decode().splitlines()
        metadata.update(openssl=version, openssl_flags=flags)
        report = {"build": metadata, "host": machine, "arms": ARMS, "warmups": 1, "rounds": len(bench.ORDERS),
                  "inventory_sha256": hashlib.sha256(data).hexdigest(), "groups": samples(lines)}
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(report))


# Keep analysis importable without compiling a driver.
if __name__ == "__main__":
    main()
