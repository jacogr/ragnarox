#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Forward one explicit ISA to xllc tests and builds in the manual comparison."""

import json
import os
from pathlib import Path
import subprocess
import sys

LEVELS = ("x86-64", "x86-64-v2", "x86-64-v3")


def flags(level):
    """Keep scheduling generic across the three instruction sets."""
    # Only the three fixed output directories can select a target.
    if level not in LEVELS:
        raise ValueError(level)
    return [f"-march={level}", "-mtune=generic"]


def main():
    """Use the benchmark's ordinary optimization and capture actual backend argv."""
    out = Path(sys.argv[0]).parent
    args = ["build/xllc", *sys.argv[1:]]
    # Let the benchmark record the version of the shared installation.
    if args[1:] == ["--version"]:
        os.execv(args[0], args)
    # Reject a changed driver before injecting target flags.
    if [a for a in args if a.startswith("-O")] != ["-O2"]:
        raise ValueError("unexpected xllc optimization")
    target = flags(out.name)
    args.extend("--clang-arg=" + a for a in target)
    # Exercise each bridge at the same ISA as the measured object.
    if args[1] == "test":
        os.execv(args[0], args)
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
    if [a for a in clang if a.startswith(("-O", "-m"))] != ["-O2", *target]:
        raise ValueError(f"unexpected backend invocation {clang}")
    evidence = dict(xllc=args, clang=clang,
                    version=subprocess.check_output([clang[0], "--version"], text=True).strip())
    (out / (Path(args[2]).stem + ".json")).write_text(json.dumps(evidence))


# Importing the fixed levels does not invoke xllc.
if __name__ == "__main__":
    main()
