#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Refuse acknowledgment on every failed close or sync in a disposable image."""

import argparse
import ctypes as c
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from incremental import BUILD, require
from owner_checkpoint import bind, finish, invoke, provision, refuse
from payload import verify
from prefix_pair import expected


def instrument(folder, level, operation, *, source=Path(__file__).with_suffix(".xlls")):
    """Leave the shim's own system calls real and redirect only the included code."""
    source = source.resolve()
    ir = folder / (operation + ".ll")
    subprocess.run([BUILD / "xllc", "expand", source, "-o", ir], cwd=verify.ROOT, check=True)
    before, separator, rest = ir.read_text().partition("define i32 @fault." + operation + "(")
    shim, end, after = rest.partition("\n}")
    original = "call i32 @" + operation + "("
    require(separator and end and original in before + after and original in shim, "missing call site")
    redirect = "call i32 @fault." + operation + "("
    ir.write_text(before.replace(original, redirect) + separator + shim + end + after.replace(original, redirect))
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    library = folder / (operation + ".so")
    subprocess.run([clang, mode, "-fPIC", level, ir, BUILD / "storage/sqlite3.o", "-o", library], check=True)
    lib = c.CDLL(str(library))
    lib.rx_break.argtypes = [c.c_int]
    lib.rx_break.restype = None
    lib.rx_remaining.restype = c.c_int
    return lib


def run(lib, folder, seed, args, retry):
    """Enumerate successful-path calls then lose each result on an independent store."""
    intent, record, prior, full = args
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        shutil.copytree(seed, root, dirs_exist_ok=True)
        lib.rx_break(1000)
        require(invoke(lib, root, intent, record) == expected(full, len(full.versions), 0)[1], "clean path")
        calls = 1000 - lib.rx_remaining()
        lib.rx_break(0)
        require(7 <= calls < 1000, "missing barriers")
    # Include the last gate close and both directory barriers on recovery.
    for index in range(1, calls + 1):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            root = Path(tmp)
            shutil.copytree(seed, root, dirs_exist_ok=True)
            lib.rx_break(index)
            require(invoke(lib, root, intent, record) is None and not lib.rx_remaining(), "lost failure")
            stranded = any(root.rglob("*pending")) or (
                (root / "db/tip").read_bytes() == prior.tips[-1] and (root / "db/log").read_bytes() != prior.log)
            # Strict refusal never cleans a partial publication.
            if stranded:
                require(not retry, "retry wrote staging")
                refuse(lib, root, intent, record)
            # Every other admitted state must converge to the independent exact pair.
            else:
                finish(lib, root, args, True)
    return calls


def main():
    """Probe both initial publication and a lost acknowledgment."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        # Each operation family has a separate image and event count.
        for operation in ("close", "fsync"):
            lib = bind(instrument(folder, "-O" + args.level, operation))
            with tempfile.TemporaryDirectory(dir=folder) as base:
                seed = Path(base)
                inputs = provision(lib, seed, True)
                fresh = run(lib, folder, seed, inputs, False)
                finish(lib, seed, inputs, True)
                retry = run(lib, folder, seed, inputs, True)
                expected_calls = 19 if operation == "close" else 11
                require(fresh == retry == expected_calls, "changed descriptor or barrier sequence")
                print(operation, fresh, retry)


# Never redirect a production binary or an unrelated verification image.
if __name__ == "__main__":
    main()
