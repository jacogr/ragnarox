# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure full calls in separate processes, alternating which engine goes first."""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
from pathlib import Path

from bench_compiler import FUSION, TAIL, fusion_enabled, tail_enabled

HERE = Path("verification/pvm")
OUT = Path("build/verification/pvm/performance")
SHARED = OUT.with_name("shared")
SCHEMA = 7
ENGINES = ("rx", "polkavm")
WINDOWS = (("Process-first", slice(0, 1)), ("Fresh admission", slice(1, 2)), ("Reused", slice(4, 14)))
CALLS = WINDOWS[-1][1].stop
INDICES = {name: list(range(window.start, window.stop)) for name, window in WINDOWS}
FIXTURE = HERE / "reference/examples/micro.txt"
ROUNDS = 6
X86_TARGET = "x86-64-v3"


# Bound each child process and propagate failures before reading its samples.
def output(*args):
    return subprocess.check_output(args, text=True, timeout=120).strip()


def build(compiler, out):
    """Use the verified PolkaVM lockfile but keep the benchmark link separate."""
    obj = out.resolve() / "perf.o"
    subprocess.run([compiler, "build", HERE / "perf.xlls", "-I", "rx-pvm=pvm",
                    "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                    "--emit=obj", "-O3", "-o", obj], check=True)
    env = dict(os.environ, PVM_BRIDGE=str(obj), CARGO_HOME=str(out.parent.resolve() / "cargo-home"),
               CARGO_TARGET_DIR=str(out.resolve() / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", "perf",
                    "--manifest-path", HERE / "reference/Cargo.toml"], env=env, check=True)
    return out / "target/release/examples/perf"


def samples(lines, engine, case):
    """Check identity, order and both clocks before accepting any measurement."""
    if len(lines) != CALLS:
        raise ValueError(f"{engine} {case}: incomplete measurements")
    record = []
    for index, line in enumerate(lines):
        backend, name, number, cpu, wall = line.split(",")
        # A quantized CPU clock can read zero even when wall time is positive.
        if (backend, name, number) != (engine, case, str(index)) or int(cpu) < 0 or int(wall) <= 0:
            raise ValueError(f"invalid {engine} {case} sample {index}")
        record.append(dict(cpu_ns=int(cpu), wall_ns=int(wall)))
    return record


def series(binary, cases, cwd=None, reverse=False, count=ROUNDS):
    """Launch a new process per engine and case. Reverse each pair every round."""
    binary = Path(binary).resolve()
    rounds, order = [], []
    for i in range(count):
        engines = list(ENGINES if (i + int(reverse)) % 2 == 0 else ENGINES[::-1])
        order.append(engines)
        record = {engine: {} for engine in engines}
        for case in cases:
            for engine in engines:
                lines = subprocess.check_output([binary, "sample", engine, case], cwd=cwd,
                                                text=True, timeout=600).splitlines()
                record[engine][case] = samples(lines, engine, case)
        rounds.append(record)
    return dict(rounds=rounds, order=order)


def compiled(compiler, out, revision):
    """Generate checked snapshots once in a process that never contributes a timing."""
    import guests

    binary, folder = guests.build(compiler, HERE, out, revision)
    paths = {case: folder / f"{case}.fixture" for case in guests.CASES}
    # A missing output must not silently reuse a fixture from an earlier build.
    for path in paths.values():
        path.unlink(missing_ok=True)
    subprocess.run([binary, "prepare"], cwd=folder, check=True, timeout=3300)
    fixtures = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}
    measurements = series(binary, guests.CASES, cwd=folder)
    # Bind the full series to the same inputs, including the initialized memory snapshots.
    for name, path in paths.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != fixtures[name]:
            raise ValueError(f"changed guest fixture: {name}")
    return dict(cases=guests.CASES, fixtures=fixtures, assets={**guests.BLOBS, **guests.DOOM},
                warmup_ticks=1320, **measurements)


def validate_protocol(data):
    """Reject legacy or relabelled windows even if all comparison arms agree."""
    # A shared schema number alone cannot establish the call boundaries.
    if data.get("schema") != SCHEMA or data.get("windows") != INDICES:
        raise ValueError("unexpected benchmark schema or windows")


def validate(group, participants=ENGINES):
    """Reject partial, mixed or unbalanced series before rendering a comparison."""
    cases = group["cases"]
    # Every workload contributes exactly one series per round.
    if len(cases) != 11 or len(set(cases)) != 11 or len(group["rounds"]) != ROUNDS:
        raise ValueError("incomplete benchmark group")
    # Balance which engine launches first.
    if group["order"] != [list(participants), list(reversed(participants))] * (ROUNDS // 2):
        raise ValueError("unexpected engine order")
    for record, engines in zip(group["rounds"], group["order"], strict=True):
        # Cross-check the insertion order captured by the launcher against the schedule.
        if list(record) != engines:
            raise ValueError("unexpected engines")
        for results in record.values():
            # Both engines must visit the same cases in fixture order.
            if list(results) != list(cases):
                raise ValueError("unexpected workloads")
            for observations in results.values():
                # CPU time can round to zero for a short call. Wall time must be positive.
                if len(observations) != CALLS or any(
                        s["wall_ns"] <= 0 or s["cpu_ns"] < 0 for s in observations):
                    raise ValueError("invalid observations")


def target_info(isa):
    """Record both requested compiler targets without capturing caller environment flags."""
    return dict(march=isa, mtune="generic", rust_cpu=isa)


def target_label(target):
    """Use one target description in ordinary and optimization comparisons."""
    return (f"Ragnaröx `-march={target['march']} -mtune={target['mtune']}`, "
            f"PolkaVM `-C target-cpu={target['rust_cpu']}`.")


def summary(data):
    """Use one median per process, retaining all observations in the report."""
    # Replay archived results with the reader from their original revision.
    validate_protocol(data)
    validate(data)
    validate(data["guests"])
    lines = [f"## PVM interpreters on {data['os']} {data['arch']}", "",
             "Ragnaröx and PolkaVM use synchronous gas.",
             f"Commit `{data['revision']}`, {data['compiler']}.",
             "Elapsed microseconds per invocation. Ratios above 1 mean Ragnaröx took longer.",
             f"{ROUNDS} paired rounds per case, alternating engine order. Each engine runs alone in a new process.",
             "Process-first includes the first admission and execution. Fresh admission repeats both after one checked call.",
             "Reused retains the second program and restores inputs. Two warmups precede ten measured calls.",
             "Process launch, fixture loading, oracle generation and result checks are outside timing.", "",
             "### Synthetic programs", ""]
    # Report what the measured build requested, independent of the replay host.
    if "target" in data:
        lines.insert(3, target_label(data["target"]))
    setting = FUSION if data["pvm_fusion"] else "unfused"
    # Old shared-loop reports predate the optional tail field.
    if data.get("pvm_tail"):
        setting += " " + TAIL
    lines.insert(3, f"Ragnaröx `-{data['optimization']} {setting}`, PolkaVM locked release.")
    # Identify the shared control without treating its name as a compiler flag.
    if data.get("pvm_tail") is False:
        lines.insert(4, "Dispatch uses the shared loop.")
    lines.extend(rows(data))
    lines.extend(["", "### Compiled guests", ""])
    lines.extend(rows(data["guests"]))
    return "\n".join(lines) + "\n"


def elapsed(data, engine, case, window):
    """Take a median within each process, then across processes."""
    return statistics.median(statistics.median(s["wall_ns"] for s in r[engine][case][window])
                             for r in data["rounds"])


def rows(data, windows=WINDOWS):
    """Compute each ratio from unrounded per-engine medians."""
    header = ["Case"]
    for label, _ in windows:
        header.extend([f"{label} RX", f"{label} PolkaVM", "RX/PolkaVM"])
    lines = ["| " + " | ".join(header) + " |", "|---|" + "---:|" * (len(header) - 1)]
    # Keep workload ratios separate because their operation counts differ.
    for case in data["cases"]:
        cells = [case]
        for _, window in windows:
            rx, polkavm = [elapsed(data, key, case, window) for key in ("rx", "polkavm")]
            cells.extend([f"{rx / 1000:.3f}", f"{polkavm / 1000:.3f}", f"{rx / polkavm:.2f}×"])
        lines.append("| " + " | ".join(cells) + " |")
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
    argparse.ArgumentParser(description=__doc__).parse_args()
    run(OUT if tail_enabled() else SHARED, os.environ.get("XLLC", "build/xllc"))


def run(out, compiler, *, isa=None, optimization="O3"):
    """Scope the selected targets to one pass, including the guest driver."""
    # The manual ISA workflow supplies one explicit target per pass.
    if isa is None and platform.machine() == "x86_64":
        isa = X86_TARGET
    env = dict(XLLC=os.fspath(compiler), RX_BENCH_OPT=optimization, RX_BENCH_ISA=isa or "")
    # Preserve caller flags on the channel Cargo reads.
    if isa:
        key = "CARGO_ENCODED_RUSTFLAGS" if "CARGO_ENCODED_RUSTFLAGS" in os.environ else "RUSTFLAGS"
        sep = "\x1f" if key == "CARGO_ENCODED_RUSTFLAGS" else " "
        prior = os.environ.get(key, "")
        env[key] = (prior + sep if prior else "") + "-C" + sep + "target-cpu=" + isa
    previous = {key: os.environ.get(key) for key in env}
    try:
        os.environ.update(env)
        measure_suite(out, HERE / "bench_compiler.py", isa, optimization)
    finally:
        # Keep subsequent passes independent even if a compiler fails.
        for key, value in previous.items():
            # Restore the distinction between an unset flag and an empty override.
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def measure_suite(out, compiler, isa, optimization):
    """Run the same checked suite with a caller-selected compiler and output directory."""
    out.mkdir(parents=True, exist_ok=True)
    report = out / "results.json"
    table = out / "summary.md"
    # Never present a stale successful run after a build or validation failure.
    for path in (report, table):
        path.unlink(missing_ok=True)
    cases = [line.split()[0] for line in FIXTURE.read_text().splitlines() if not line.startswith("#")]
    # Reject dropped or duplicated workloads even if both engines agree.
    if len(cases) != 11 or len(set(cases)) != 11:
        raise ValueError("expected eleven distinct PVMBEN01 cases")
    data = dict(schema=SCHEMA, pvm_fusion=fusion_enabled(), pvm_tail=tail_enabled(),
                revision=output("git", "rev-parse", "HEAD"),
                dirty=bool(output("git", "status", "--porcelain")),
                os=platform.system(), arch=platform.machine(), compiler=output(compiler, "--version"),
                cpu=cpu_model(), cargo=output("cargo", "--version"),
                run_id=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
                polkavm=next(line.split("#")[-1].rstrip('"') for line in
                             (HERE / "reference/Cargo.lock").read_text().splitlines()
                             if line.startswith('source = "git+https://github.com/paritytech/polkavm?')),
                rust=output("rustc", "--version"), fixture=hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                lock=hashlib.sha256((HERE / "reference/Cargo.lock").read_bytes()).hexdigest(),
                cases=cases, windows=INDICES)
    data["optimization"] = optimization
    # Historical reports and hosts using their compiler defaults omit this field.
    if isa is not None:
        data["target"] = target_info(isa)
    # Check the measured entry points before timing either driver.
    for source in ("perf.xlls", "guest.xlls"):
        subprocess.run([compiler, "test", HERE / source, "-I", "rx-pvm=pvm",
                        "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                        "-I", "vendor/xllc-bindings/bindings/libc", "-O3"], check=True)
    binary = build(compiler, out)
    data.update(series(binary, cases))
    data["guests"] = compiled(compiler, out, data["polkavm"])
    data["bridges"] = {name: json.loads((out / f"{name}.json").read_text())
                       for name in ("perf", "guest")}
    # Require the actual synthetic and guest compiler arguments to match the report.
    for bridge in data["bridges"].values():
        # Reject a missing, duplicated or unintended define.
        if bridge["xllc"].count(FUSION) != int(data["pvm_fusion"]):
            raise ValueError("inconsistent PVM fusion flags")
        # Match the selected dispatch mode in both bridges.
        if bridge["xllc"].count(TAIL) != int(data["pvm_tail"]):
            raise ValueError("inconsistent PVM tail flags")
    text = summary(data)
    report.write_text(json.dumps(data, indent=2) + "\n")
    table.write_text(text)
    print(text)


# Importing the report helpers for replay must never launch a benchmark.
if __name__ == "__main__":
    main()
