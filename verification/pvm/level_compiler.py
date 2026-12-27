#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Comparison-only xllc launcher. The staged bridges retain their ordinary flags."""

import json
import os
import subprocess
import sys
from pathlib import Path

compiler = "build/xllc"
args = sys.argv[1:]
# Pass version queries through to the same executable used for both levels.
if args == ["--version"]:
    os.execv(compiler, [compiler, *args])

out = Path(sys.argv[0]).parent
flag = "-" + out.name
# Refuse to silently override a changed benchmark configuration.
if flag not in ("-O2", "-O3") or [a for a in args if a.startswith("-O")] != ["-O2"]:
    raise ValueError("unexpected optimization flags")
args[args.index("-O2")] = flag
# Exercise the exact selected level before building its measured object.
if args[0] == "test":
    os.execv(compiler, [compiler, *args])
# Only measured object builds need verbose Clang evidence.
if args[0] != "build" or "--emit=obj" not in args:
    raise ValueError("expected an object build")
result = subprocess.run([compiler, *args, "--verbose"], text=True, stderr=subprocess.PIPE)
sys.stderr.write(result.stderr)
result.check_returncode()
# Require the actual Clang invocation to agree with the requested xllc level.
stages = [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]
clang, = [stage["argv"] for stage in stages if stage["stage"] == "compile"]
# Reject a missing, duplicated or overridden level.
if [a for a in clang if a.startswith("-O")] != [flag]:
    raise ValueError("unexpected Clang optimization")
version = subprocess.check_output([clang[0], "--version"], text=True).strip()
(out / (Path(args[1]).stem + ".json")).write_text(json.dumps(
    dict(xllc=args, clang=clang, version=version)))
