# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure full calls in separate processes, alternating which engine goes first."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path

HERE = Path("verification/pvm")
OUTPUTS = {"bounded": Path("build/verification/pvm/performance"),
           "gas-only": Path("build/verification/pvm/performance-gas-only")}
FIXTURE = HERE / "reference/examples/micro.txt"
ROUNDS = 6
X86_TARGET = "x86-64-v3"


# Bound each child process and propagate failures before reading its samples.
def output(*args):
    return subprocess.check_output(args, text=True, timeout=120).strip()


def build(compiler, here, out):
    """Use the verified PolkaVM lockfile but keep the benchmark link separate."""
    obj = out.resolve() / "perf.o"
    subprocess.run([compiler, "build", here / "perf.xlls", "-I", "rx-pvm=pvm",
                    "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                    "--emit=obj", "-O3", "-o", obj], check=True)
    env = dict(os.environ, PVM_BRIDGE=str(obj), CARGO_HOME=str(out.parent.resolve() / "cargo-home"),
               CARGO_TARGET_DIR=str(out.resolve() / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", "perf",
                    "--manifest-path", HERE / "reference/Cargo.toml"], env=env, check=True)
    return out / "target/release/examples/perf"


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


def target_info(isa):
    """Record both requested compiler targets without capturing caller environment flags."""
    return dict(march=isa, mtune="generic", rust_cpu=isa)


def target_label(target):
    """Use one target description in ordinary and optimization comparisons."""
    return (f"Ragnaröx `-march={target['march']} -mtune={target['mtune']}`, "
            f"PolkaVM `-C target-cpu={target['rust_cpu']}`.")


def summary(data):
    """Use one median per process, retaining all observations in the report."""
    # Older reports used only the bounded Ragnaröx bridge.
    mode = data.get("rx_mode", "bounded")
    lines = [f"## PVM interpreters on {data['os']} {data['arch']}", "",
             f"Ragnaröx **{mode}** and PolkaVM **gas-only**. Both use synchronous gas.",
             f"Commit `{data['revision']}`, {data['compiler']}.",
             "Elapsed microseconds per invocation. Ratios above 1 mean Ragnaröx took longer.",
             "Cold includes admission. Reused calls restore guest state before execution.", "",
             "### Synthetic programs", ""]
    # Report what the measured build requested, independent of the replay host.
    if "target" in data:
        lines.insert(3, target_label(data["target"]))
    # Pre-default reports may omit the optimization or carry the historical O2 label.
    if "optimization" in data:
        lines.insert(3, f"Ragnaröx `-{data['optimization']}`, PolkaVM locked release.")
    lines.extend(rows(data))
    # Allow synthetic-only reports when replaying samples with current engine keys.
    if "guests" in data:
        lines.extend(["", "### Compiled guests", ""])
        lines.extend(rows(data["guests"]))
    return "\n".join(lines) + "\n"


def elapsed(data, engine, case, window):
    """Take a median within each process, then across processes."""
    return statistics.median(statistics.median(s["wall_ns"] for s in r[engine][case][window])
                             for r in data["rounds"])


def rows(data):
    """Apply identical cold and reused windows to both workload groups."""
    lines = ["| Case | Cold RX | Cold PolkaVM | RX/PolkaVM | Reused RX | Reused PolkaVM | RX/PolkaVM |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    # Keep workload ratios separate because their operation counts differ.
    for case in data["cases"]:
        cells = [case]
        # Compare cold calls separately and exclude all three warmups from reuse.
        for window in (slice(0, 1), slice(3, 13)):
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=OUTPUTS, default="bounded",
                        help="Ragnaröx public execution mode (default bounded)")
    mode = parser.parse_args().mode
    run(mode, OUTPUTS[mode], os.environ.get("XLLC", "build/xllc"))


def run(mode, out, compiler, *, isa=None, optimization="O3"):
    """Scope the selected targets to one pass, including the unchanged guest driver."""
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
        measure_suite(mode, out, HERE / "bench_compiler.py", isa, optimization)
    finally:
        # Keep subsequent passes independent even if a compiler fails.
        for key, value in previous.items():
            # Restore the distinction between an unset flag and an empty override.
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def measure_suite(mode, out, compiler, isa, optimization):
    """Run the same checked suite with a caller-selected compiler and output directory."""
    import guests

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
    limits = dict(synthetic=2560128, compiled=10000000000) if mode == "bounded" else None
    data = dict(schema=4, rx_mode=mode, rx_attempt_limits=limits, polkavm_mode="gas-only",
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
                cases=cases, rounds=[])
    data["optimization"] = optimization
    # Historical reports and hosts using their compiler defaults omit this field.
    if isa is not None:
        data["target"] = target_info(isa)
    # Supply the selected adapter without changing the historical guest driver.
    # Only the two bridge roots are staged. Cargo uses the original locked tree.
    with tempfile.TemporaryDirectory(dir=out) as folder:
        here = Path(folder)
        (here / "reference").symlink_to((HERE / "reference").resolve(), target_is_directory=True)
        adapter = "mode.xlls" if mode == "bounded" else "gas-only.xlls"
        shutil.copyfile(HERE / adapter, here / "mode.xlls")
        # Exercise each entry point with its actual adapter before timing.
        for source in ("perf.xlls", "guest.xlls"):
            shutil.copyfile(HERE / source, here / source)
            subprocess.run([compiler, "test", here / source, "-I", "rx-pvm=pvm",
                            "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                            "-I", "vendor/xllc-bindings/bindings/libc", "-O3"], check=True)
        binary = build(compiler, here, out)
        # Alternate first position to balance transient load and thermal effects.
        for i in range(ROUNDS):
            order = ["rx", "polkavm"] if i % 2 == 0 else ["polkavm", "rx"]
            data["rounds"].append({key: measure(binary, key, cases) for key in order})
        data["guests"] = guests.measure(compiler, here, out, data["polkavm"])
    data["bridges"] = {name: json.loads((out / f"{name}.json").read_text())
                       for name in ("perf", "guest")}
    text = summary(data)
    report.write_text(json.dumps(data, indent=2) + "\n")
    table.write_text(text)
    print(text)


# Importing the report helpers for replay must never launch a benchmark.
if __name__ == "__main__":
    main()
