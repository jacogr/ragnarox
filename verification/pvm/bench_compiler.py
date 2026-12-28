#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Apply the same optimization and optional ISA to both current benchmark bridges."""

import json
import os
from pathlib import Path
import subprocess
import sys

LEVELS = ("x86-64", "x86-64-v2", "x86-64-v3")
FUSION = "-Dpvm_fusion"
TAIL = "-Dpvm_tail"


def tail_enabled():
    """Match the native wrapper's default tail dispatch."""
    value = os.environ.get("PVM_TAIL", "1")
    # A misspelled dispatch mode would invalidate the comparison.
    if value not in ("0", "1"):
        raise ValueError("PVM_TAIL must be 0 or 1")
    return value == "1"


def fusion_enabled():
    """Match the native wrapper's default and reject ambiguous measurements."""
    value = os.environ.get("PVM_FUSION", "1")
    # Only the explicit control build omits the define.
    if value not in ("0", "1"):
        raise ValueError("PVM_FUSION must be 0 or 1")
    return value == "1"


def flags(level):
    """Keep scheduling generic across the three instruction sets."""
    # Limit native and comparison builds to the same three known targets.
    if level not in LEVELS:
        raise ValueError(level)
    return [f"-march={level}", "-mtune=generic"]


def main():
    """Use the benchmark's ordinary optimization and capture actual backend argv."""
    args = [os.environ["XLLC"], *sys.argv[1:]]
    # Let the benchmark record the version of the shared installation.
    if args[1:] == ["--version"]:
        os.execvp(args[0], args)
    # Match the checked bridge and the timed object.
    if fusion_enabled():
        args.append(FUSION)
    # The explicit shared-loop control omits the tail define.
    if tail_enabled():
        args.append(TAIL)
    # The archived guest builder still supplies -O2. Replace its flag in place.
    original, = [a for a in args if a.startswith("-O")]
    level = "-" + os.environ["RX_BENCH_OPT"]
    # Only the manual optimization comparison selects -O2 for current builds.
    if original not in ("-O2", "-O3") or level not in ("-O2", "-O3"):
        raise ValueError("unexpected xllc optimization")
    args[args.index(original)] = level
    isa = os.environ["RX_BENCH_ISA"]
    target = flags(isa) if isa else []
    args.extend("--clang-arg=" + a for a in target)
    # Exercise each bridge at the same ISA as the measured object.
    if args[1] == "test":
        os.execvp(args[0], args)
    # Only the two measured object builds produce evidence files.
    if args[1] != "build" or "--emit=obj" not in args:
        raise ValueError("expected an object build")
    args.append("--verbose")
    run = subprocess.run(args, text=True, stderr=subprocess.PIPE)
    sys.stderr.write(run.stderr)
    run.check_returncode()
    stages = [json.loads(line) for line in run.stderr.splitlines() if line.startswith("{")]
    clang, = [s["argv"] for s in stages if s["stage"] == "compile"]
    # A missing or duplicate target flag invalidates the entire pass.
    if [a for a in clang if a.startswith(("-O", "-m"))] != [level, *target]:
        raise ValueError(f"unexpected backend invocation {clang}")
    evidence = dict(xllc=args, clang=clang,
                    version=subprocess.check_output([clang[0], "--version"], text=True).strip())
    Path(args[args.index("-o") + 1]).with_suffix(".json").write_text(json.dumps(evidence))


# Importing the fixed levels does not invoke xllc.
if __name__ == "__main__":
    main()
