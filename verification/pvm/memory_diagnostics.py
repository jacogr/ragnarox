# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Repeat the checked guest measurements and vary two-page work after linked inspection."""

import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile

import bench
import guests
from linked import OUT, digest

ENGINES = ("rx", "polkavm")
COUNTS = (1, 100, 1000, 4000)
OFFSETS = (0, 4, 8)
ROUNDS = 16


def variants(path):
    """Change the loop bound, address and independent oracles of one PVMBEN01 row."""
    lines = bench.FIXTURE.read_text().splitlines()
    base, = [line.split() for line in lines if line.startswith("memory-aligned-1000 ")]
    # Only the four-byte branch immediate is variable in the instruction stream.
    if base[1].count("e8030000") != 1 or base[2:8] != ["52029", "1", "0", "0", "1000", "0"]:
        raise ValueError("unexpected two-page fixture")
    rows = []
    # Keep one page pair mapped even for a single iteration.
    for n in COUNTS:
        # Two aligned addresses flank an unaligned word on the same page.
        for offset in OFFSETS:
            row = base.copy()
            row[0] = f"memory-{n}-{offset}"
            row[1] = base[1].replace("e8030000", n.to_bytes(4, "little").hex())
            row[2], row[4], row[6] = str(52 * n + 29), str(offset), str(n)
            # Register 9 retains its high bits. Registers 7 and 10 end at n.
            for start in (8, 21):
                row[start + 9] = f"{int(base[start + 9], 16) + offset:x}"
            row[21 + 7] = row[21 + 10] = f"{n:x}"
            rows.append(row)
    random.Random(188).shuffle(rows)
    path.write_text("".join(" ".join(row) + "\n" for row in rows))
    return [row[0] for row in rows]


def build(folder, scratch, fixture):
    """Use a separate locked Cargo build so neither original executable can be replaced."""
    root = scratch / "reference"
    shutil.copytree(bench.HERE / "reference", root)
    shutil.copyfile(fixture, root / "examples/micro.txt")
    env = dict(os.environ, PVM_BRIDGE=str((folder / "perf.o").resolve()),
               CARGO_HOME=str((folder.parent / "cargo-home").resolve()),
               CARGO_TARGET_DIR=str(scratch / "target"))
    # Select the same target on Cargo's active flag channel as in the original run.
    key = "CARGO_ENCODED_RUSTFLAGS" if "CARGO_ENCODED_RUSTFLAGS" in env else "RUSTFLAGS"
    sep = "\x1f" if key == "CARGO_ENCODED_RUSTFLAGS" else " "
    env[key] = (env[key] + sep if env.get(key) else "") + "-C" + sep + "target-cpu=" + bench.X86_TARGET
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline", "--example", "perf",
                    "--manifest-path", root / "Cargo.toml"], env=env, check=True)
    return scratch / "target/release/examples/perf"


def medians(rounds, engine, case):
    """Give each process equal weight and exclude both intervening warmups."""
    return {key: bench.elapsed(rounds, engine, case, window)
            for key, (_, window) in zip(("process_first_ns", "admission_ns", "reused_ns"), bench.WINDOWS)}


def main():
    """Bind the diagnostic samples to the inspected links and fixture."""
    folder = bench.SHARED.resolve()
    source = OUT / "offsets.json"
    links = json.loads(source.read_text())["examples"]
    binary = folder / "target/release/examples/guests"
    # Check both inputs again immediately before the extra processes.
    if (digest(binary) != links["guests"]["binary_sha256"] or
            digest(folder / "perf.o") != links["perf"]["object_sha256"]):
        raise ValueError("linked diagnostic inputs changed")
    out = OUT / "diagnostics"
    out.mkdir()
    # Reuse the exact serialized inputs from the benchmark, without an in-process oracle.
    fixtures = json.loads((folder / "results.json").read_text())["guests"]["fixtures"]
    cases = guests.CASES[:4]
    for name in cases:
        if digest(folder / "guests" / f"{name}.fixture") != fixtures[name]:
            raise ValueError(f"{name} changed after measurement")
    guest = bench.series(binary, cases, cwd=folder / "guests", count=ROUNDS)
    fixture = out / "micro.txt"
    cases = variants(fixture)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        perf = build(folder, Path(tmp), fixture)
        rounds = bench.series(perf, cases, count=ROUNDS)
        hashes = dict(fixtures=fixtures, offsets=digest(source), guests=digest(binary), perf_object=digest(folder / "perf.o"),
                      diagnostic_perf=digest(perf), micro=digest(fixture),
                      perf_source=digest(bench.FIXTURE.with_name("perf.rs")))
    summary = {}
    # Fit the reused medians separately for each engine and address.
    for e in ENGINES:
        times = {case: medians(rounds, e, case) for case in cases}
        fits = {}
        # Pooling offsets would mix alignment effects into the iteration cost.
        for offset in OFFSETS:
            values = [times[f"memory-{n}-{offset}"]["reused_ns"] for n in COUNTS]
            slope, intercept = statistics.linear_regression(COUNTS, values)
            fits[offset] = dict(ns_per_iteration=slope, intercept_ns=intercept)
        summary[e] = dict(memset_100000=medians(guest, e, "memset-100000"), synthetic=times, fits=fits)
    report = dict(sha256=hashes, summary=summary, guests=guest, synthetic=rounds)
    (out / "memory.json").write_text(json.dumps(report, indent=2) + "\n")
    sums = [f"{digest(path)}  {path.name}\n" for path in sorted(out.iterdir())]
    (out / "SHA256SUMS").write_text("".join(sums))


# Importing fixture helpers must never start measurements.
if __name__ == "__main__":
    main()
