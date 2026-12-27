# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure full calls in separate processes, alternating which engine goes first."""

import hashlib
import json
import os
import platform
import statistics
import subprocess
from pathlib import Path

HERE = Path("verification/pvm")
OUT = Path("build/verification/pvm/performance")
FIXTURE = HERE / "reference/examples/micro.txt"
ROUNDS = 6


# Bound each child process and propagate failures before reading its samples.
def output(*args):
    return subprocess.check_output(args, text=True, timeout=120).strip()


def build(compiler):
    """Use the verified PolkaVM lockfile but keep the benchmark link separate."""
    obj = OUT.resolve() / "perf.o"
    subprocess.run([compiler, "build", HERE / "perf.xlls", "-I", "rx-pvm=pvm",
                    "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                    "--emit=obj", "-O2", "-o", obj], check=True)
    env = dict(os.environ, PVM_BRIDGE=str(obj), CARGO_HOME=str(OUT.parent.resolve() / "cargo-home"),
               CARGO_TARGET_DIR=str(OUT.resolve() / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", "perf",
                    "--manifest-path", HERE / "reference/Cargo.toml"], env=env, check=True)
    return OUT / "target/release/examples/perf"


def measure(binary, engine, cases):
    """Reject missing, reordered or invalid samples before calculating any ratios."""
    lines = output(binary, engine).splitlines()
    # Each case must emit one cold call, two warmups and ten reused calls.
    if len(lines) != 13 * len(cases):
        raise ValueError(f"{engine}: incomplete measurements")
    record = {}
    # Require the same fixture order in both engines so rows cannot shift.
    for i, case in enumerate(cases):
        samples = []
        # The first three calls include cold admission and two more warmups.
        for j in range(13):
            backend, name, index, cpu, wall = lines[13 * i + j].split(",")
            # Allow a quantized CPU clock but require positive elapsed time.
            if (backend, name, int(index)) != (engine, case, j) or int(cpu) < 0 or int(wall) <= 0:
                raise ValueError(f"invalid {engine} {case} sample {j}")
            samples.append(dict(cpu_ns=int(cpu), wall_ns=int(wall)))
        record[case] = samples
    return record


def summary(data):
    """Use one median per process, retaining all observations in the report."""
    lines = [f"## PVM interpreters on {data['os']} {data['arch']}", "",
             f"Commit `{data['revision']}`, {data['compiler']}.",
             "Elapsed microseconds per invocation. Ratios above 1 mean Ragnaröx took longer.",
             "Cold includes admission. Reused calls restore guest state before execution.", "",
             "### Synthetic programs", ""]
    lines.extend(rows(data))
    # Older saved reports contain just the eleven synthetic cases.
    if "guests" in data:
        lines.extend(["", "### Compiled guests", ""])
        lines.extend(rows(data["guests"]))
    return "\n".join(lines) + "\n"


def rows(data):
    """Apply identical cold and reused windows to both workload groups."""
    met = [0, 0]
    lines = ["| Case | Cold RX | Cold Parity | RX/Parity | Reused RX | Reused Parity | RX/Parity |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    # Keep workload ratios separate because their operation counts differ.
    for case in data["cases"]:
        cells = [case]
        # Compare cold calls separately and exclude all three warmups from reuse.
        for index, window in enumerate((slice(0, 1), slice(3, 13))):
            rx, parity = [
                statistics.median(statistics.median(s["wall_ns"] for s in r[key][case][window])
                                  for r in data["rounds"]) for key in ("rx", "parity")]
            # Compare unrounded medians so small misses cannot count as ties.
            met[index] += int(rx <= parity)
            cells.extend([f"{rx / 1000:.3f}", f"{parity / 1000:.3f}", f"{rx / parity:.2f}×"])
        lines.append("| " + " | ".join(cells) + " |")
    total = len(data["cases"])
    lines.extend(["", f"At or faster than Parity in {met[0]}/{total} cold and {met[1]}/{total} reused cases."])
    return lines


# Identify the runner even on ARM systems without an x86-style model name.
def cpu_model():
    info = Path("/proc/cpuinfo")
    # Linux exposes CPU identifiers here. Other hosts use platform below.
    if info.exists():
        # A single processor identifier is enough for the job report.
        for line in info.read_text().splitlines():
            # ARM runners may publish only the numeric part identifier.
            if line.startswith(("model name", "CPU part")):
                return line.partition(":")[2].strip()
    return platform.processor() or platform.machine()


# Build once and publish the comparison only after every process succeeds.
def main():
    import guests

    OUT.mkdir(parents=True, exist_ok=True)
    report = OUT / "results.json"
    table = OUT / "summary.md"
    # Never present a stale successful run after a build or validation failure.
    for path in (report, table):
        path.unlink(missing_ok=True)
    compiler = os.environ.get("XLLC", "build/xllc")
    cases = [line.split()[0] for line in FIXTURE.read_text().splitlines() if not line.startswith("#")]
    # Reject dropped or duplicated workloads even if both engines agree.
    if len(cases) != 11 or len(set(cases)) != 11:
        raise ValueError("expected eleven distinct PVMBEN01 cases")
    data = dict(schema=2, revision=output("git", "rev-parse", "HEAD"),
                dirty=bool(output("git", "status", "--porcelain")),
                os=platform.system(), arch=platform.machine(), compiler=output(compiler, "--version"),
                cpu=cpu_model(), cargo=output("cargo", "--version"),
                run_id=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
                polkavm=next(line.split("#")[-1].rstrip('"') for line in
                             (HERE / "reference/Cargo.lock").read_text().splitlines()
                             if line.startswith('source = "git+https://github.com/paritytech/polkavm?')),
                rust=output("rustc", "--version"), fixture=hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                lock=hashlib.sha256((HERE / "reference/Cargo.lock").read_bytes()).hexdigest(),
                cases=cases, rounds=[])
    binary = build(compiler)
    # Alternate first position to balance transient load and thermal effects.
    for i in range(ROUNDS):
        order = ["rx", "parity"] if i % 2 == 0 else ["parity", "rx"]
        data["rounds"].append({key: measure(binary, key, cases) for key in order})
    data["guests"] = guests.measure(compiler, HERE, OUT, data["polkavm"])
    text = summary(data)
    report.write_text(json.dumps(data, indent=2) + "\n")
    table.write_text(text)
    print(text)


# Importing the report helpers for replay must never launch a benchmark.
if __name__ == "__main__":
    main()
