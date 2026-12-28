# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Repeat the checked guest prefix and vary two-page work after linked inspection."""

import json
import os
from pathlib import Path
import random
import shutil
import signal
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


def prefix(binary, folder):
    """The original guest driver prints each row only after checking the whole result."""
    records = {e: {} for e in ENGINES}
    with subprocess.Popen([binary], cwd=folder, stdout=subprocess.PIPE, text=True) as child:
        try:
            # Preserve the three preceding workloads and their alternating pair order.
            for case in guests.CASES[:4]:
                # Read one cold pair, two warmups and ten reused pairs.
                for i in range(13):
                    # The driver starts with Ragnaröx and reverses the order each sample.
                    for engine in ENGINES[::1 if i % 2 == 0 else -1]:
                        label, name, index, cpu, wall = child.stdout.readline().strip().split(",")
                        # A short, reordered or invalid prefix cannot supply a cold sample.
                        if (label, name, int(index)) != (engine, case, i) or int(cpu) < 0 or int(wall) <= 0:
                            raise ValueError(f"invalid {engine} {case} sample {i}")
                        records[engine].setdefault(case, []).append(dict(cpu_ns=int(cpu), wall_ns=int(wall)))
        finally:
            # Stop only this disposable process, before running the long guest suite.
            child.terminate()
            status = child.wait(timeout=10)
        # A crash or early exit must never look like intentional termination.
        if status != -signal.SIGTERM:
            raise ValueError(f"unexpected guests exit {status}")
    return records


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
    samples = [r[engine][case] for r in rounds]
    cold = [s[0]["wall_ns"] for s in samples]
    reused = [statistics.median(v["wall_ns"] for v in s[3:]) for s in samples]
    return dict(cold_ns=statistics.median(cold), reused_ns=statistics.median(reused))


def main():
    """Bind the diagnostic samples to the inspected gas-only links and fixture."""
    folder = bench.OUTPUTS["gas-only"].resolve()
    source = OUT / "gas-only/offsets.json"
    links = json.loads(source.read_text())["examples"]
    binary = folder / "target/release/examples/guests"
    # Check both inputs again immediately before the extra processes.
    if (digest(binary) != links["guests"]["binary_sha256"] or
            digest(folder / "perf.o") != links["perf"]["object_sha256"]):
        raise ValueError("linked diagnostic inputs changed")
    out = OUT / "diagnostics"
    out.mkdir()
    # These are the only two input blobs consumed by the checked prefix.
    for name in ("minimal.polkavm", "memset.polkavm"):
        # Fresh processes reopen the files after the original suite checked them.
        if digest(folder / "guests" / name) != guests.BLOBS[f"pvm-guests/{name}"]:
            raise ValueError(f"{name} changed after measurement")
    guest = [prefix(binary, folder / "guests") for _ in range(ROUNDS)]
    fixture = out / "micro.txt"
    cases = variants(fixture)
    rounds = []
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        perf = build(folder, Path(tmp), fixture)
        # Alternate whole engine processes within each paired round.
        for i in range(ROUNDS):
            order = ENGINES if i % 2 == 0 else ENGINES[::-1]
            rounds.append({e: bench.measure(perf, e, cases) for e in order})
        hashes = dict(offsets=digest(source), guests=digest(binary), perf_object=digest(folder / "perf.o"),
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
    report = dict(sha256=hashes, summary=summary, guest_prefix=guest, synthetic_rounds=rounds)
    (out / "memory.json").write_text(json.dumps(report, indent=2) + "\n")
    sums = [f"{digest(path)}  {path.name}\n" for path in sorted(out.iterdir())]
    (out / "SHA256SUMS").write_text("".join(sums))


# Importing fixture helpers must never start measurements.
if __name__ == "__main__":
    main()
