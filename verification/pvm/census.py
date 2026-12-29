# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Instrument a disposable gas-metered interpreter and run each checked input once."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import bench
import guests
from pairs import heldout, report

ROOT = bench.HERE / "pairs"
OUT = Path("build/verification/pvm/census").resolve()
CARGO = OUT.parent / "cargo-home"


def replace(text, old, new):
    """Fail closed if a staged instrumentation site has moved or multiplied."""
    # Every hook belongs to exactly one execution or admission site.
    if text.count(old) != 1:
        raise ValueError(f"expected a single {old!r}")
    return text.replace(old, new)


def instrument(tmp):
    """Observe each entry and continuation without breaking the tail call."""
    shutil.copytree("pvm", tmp / "pvm")
    path = tmp / "pvm/interpreter.xlls"
    init = "~owner/program = %program"
    text = replace(path.read_text(), init, init + "\n\t@census.scan(%program)")
    # Emit unlikely after metering so the original PC remains in the adjacency trace.
    omit = "&if icmp eq i8 %i/op, 2 { &continue }"
    text = replace(text, omit, "")
    host = "&if icmp eq i8 %op, 10 { &ret @thread.host }"
    text = replace(text, host, host + "\n\t; Record the original marker PC without changing machine state.\n"
                   "\t&if icmp eq i8 %op, 2 { &ret @census.marker }")
    # Sample the original handler before it can patch its own slot. Keep
    # every musttail immediately adjacent to its return.
    for slot, fetch in (("&(zext i32 ~index to i64)", "%fn = ~t/table/handlers[&(zext i32 ~index to i64)]"),
                        ("%at", "%fn = load ptr, ptr %slot.ptr")):
        text = replace(text, fetch, fetch + f"""
        %origin = zext i32 ~t/table/entries[{slot}]/pc to i64
        call void @census_hit(i64 %origin, i64 &(zext i1 &(icmp eq ptr %fn, @thread.debit) to i64),
            i64 {slot})""")
    path.write_text(text + "\n" + (ROOT / "count.xlls").read_text())
    shutil.copytree(bench.HERE / "reference", tmp / "reference")


def build(tmp, example):
    """Retain the original oracles, replacing timing output only in the scratch tree."""
    path = tmp / f"reference/examples/{example}.rs"
    loop = "for sample in 0..13" if example == "guests" else "for sample in 0..calls"
    text = replace(path.read_text(), loop, "for sample in 0..1")
    source = "perf"
    imports = ["-I", f"rx-pvm={tmp}/pvm", "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
               "-I", "llvm=vendor/xllc-bindings/bindings/llvm"]
    features = []
    # The compiled suite checks both engines and includes independent RV64 tests.
    if example == "guests":
        source = "guest"
        imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
        features = ["--features", "polkavm-linker"]
        text = replace(text, 'println!("{engine},{},{sample},{elapsed},{wall}", c.name);',
                       'let _ = (elapsed, wall);\n            // Only Ragnaröx uses the staged counters.\n'
                       '            if rx { census_finish(c.name, &wire); }')
        text = replace(text, 'fn main() {', 'fn main() {\n    // Validation is a separate invocation.\n'
                       '    if std::env::args().nth(1).as_deref() == Some("--holdout") { heldout(); return; }')
        text += "\n" + (ROOT / "heldout.rs").read_text()
    else:
        # Synthetic rows already carry independent register and memory oracles.
        text = replace(text, 'println!("{},{},{},{},{}", engine, c.name, sample, cpu, wall);',
                       'let _ = (cpu, wall); census_finish(c.name, &c.wire);')
    path.write_text(text + "\n" + (ROOT / "count.rs").read_text())
    obj = tmp / f"{source}.o"
    subprocess.run(["tools/native-xllc", "build", bench.HERE / f"{source}.xlls", *imports,
                    "--emit=obj", "-O3", "-o", obj], check=True,
                   env=dict(os.environ, PVM_FUSION="0"))
    env = dict(os.environ, PVM_BRIDGE=str(obj), CARGO_HOME=str(CARGO), CARGO_TARGET_DIR=str(OUT / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", example, *features,
                    "--manifest-path", tmp / "reference/Cargo.toml"], env=env, check=True)
    return OUT / "target/release/examples" / example


def main():
    """Publish only a complete census from the pinned interpreter and both drivers."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--holdout", action="store_true", help="validate the already frozen selection")
    holdout = parser.parse_args().holdout
    revision = bench.output("git", "rev-parse", "HEAD")
    # The independent ELFs must come from the same commit as the locked linker.
    lock = (bench.HERE / "reference/Cargo.lock").read_text()
    if f"#{heldout.REVISION}" not in lock:
        raise ValueError("unexpected PolkaVM lockfile")
    out = OUT / ("validation" if holdout else "training")
    out.mkdir(parents=True, exist_ok=True)
    frozen = None
    # Validation must use the training report from this revision.
    if holdout:
        frozen = json.loads((OUT / "training/census.json").read_text())
        # Refuse stale results after a checkout or dependency change.
        if frozen["revision"] != revision or frozen["polkavm"] != heldout.REVISION:
            raise ValueError("training revision differs")
    # A failed run cannot leave a previous selection in place.
    for name in ("summary.md", "census.json"):
        (out / name).unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as directory:
        tmp = Path(directory)
        instrument(tmp)
        commands = []
        # The independent suite has its own process and consumes no training data.
        if holdout:
            commands.append((build(tmp, "guests"), ["--holdout"]))
            expected = heldout.prepare(tmp, CARGO, heldout.REVISION)
        else:
            # Keep both original suites together for the training vote.
            commands.append((build(tmp, "perf"), ["rx"]))
            commands.append((build(tmp, "guests"), []))
            guests.prepare(tmp, CARGO, heldout.REVISION)
            expected = [line.split()[0] for line in bench.FIXTURE.read_text().splitlines()
                        if not line.startswith("#")] + guests.CASES
            # All original inputs must be present even if a fixture was edited.
            if len(expected) != 22:
                raise ValueError("expected 22 original cases")
        # Keep raw checked traces for deterministic reanalysis without recompiling.
        for binary, args in commands:
            with (out / f"{binary.name}.txt").open("w") as stream:
                subprocess.run([binary, *args], cwd=tmp, stdout=stream, timeout=3300, check=True)
        report.publish(out, expected, revision, frozen)
        print(out / "summary.md")


# Importing the staging helpers never starts a census.
if __name__ == "__main__":
    main()
