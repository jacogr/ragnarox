#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Interrupt a private worker at native publication boundaries and verify reopen."""

import argparse
import ctypes as c
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from checkpoint import BUILD
from payload import verify


def instrument(out, level, source=Path(__file__).resolve().with_suffix(".xlls"), libraries=(),
               *, rename_owner="publication.stage", flags=()):
    """Redirect one call per named function in a scratch copy of expanded IR."""
    ir = out / "probe.ll"
    subprocess.run([verify.ROOT / "build/xllc", "expand", source, *flags, "-o", ir], cwd=verify.ROOT, check=True)
    text = ir.read_text()
    # Restrict redirects to the production call sites, leaving shim calls real.
    for owner, original, substitute in (("file.write", "write", "write"),
                                         ("file.sync", "fsync", "sync"),
                                         (rename_owner, "renameat", "rename")):
        lines = [line for line in text.splitlines() if line.startswith("define ") and f"@{owner}(" in line]
        # Fail on tooling changes instead of silently missing a hook.
        if len(lines) != 1:
            raise ValueError(f"unexpected definition count for {owner}")
        start = text.index(lines[0])
        end = text.index("\n}", start)
        body = text[start:end]
        name = f"@{original}("
        # Each operation has exactly one selected external call site.
        if body.count(name) != 1:
            raise ValueError(f"unexpected call count for {original}")
        text = text[:start] + body.replace(name, f"@fault.{substitute}(") + text[end:]
    ir.write_text(text)
    library = out / "faults.so"
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    subprocess.run([clang, mode, "-fPIC", level, ir, *libraries, "-o", library], check=True)
    return library


def bind(library):
    """Bind the same probe in the parent and independent crash workers."""
    lib = c.CDLL(str(library))
    ptr, size, flag = c.c_void_p, c.c_uint64, c.c_bool
    lib.rx_init.argtypes = [c.c_int]
    lib.rx_publish.argtypes = [c.c_int, ptr, flag, size, ptr, size, ptr, size, flag]
    lib.rx_init.restype = lib.rx_publish.restype = flag
    lib.rx_arm.argtypes = [size, c.c_int]
    lib.rx_arm.restype = None
    return lib


def attempt(lib, fd, at, mode):
    """Try replacing a head while preserving the previous immutable intent."""
    lib.rx_arm(at, mode)
    return lib.rx_publish(fd, None, False, 1, b"a", 1, b"b", 1, True)


def check(lib, library, root, at, mode):
    """Start from an acknowledged generation, then fail or interrupt its successor."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    # Keep one private parent alive across the worker exit.
    try:
        lib.rx_arm(0, 0)
        # Seed the durable intent before any injected failure.
        if not lib.rx_init(fd) or not lib.rx_publish(fd, None, False, 0, None, 0, b"a", 1, True):
            raise ValueError("fixture failed")
        anchor = (root / "db/tip").read_bytes()
        succeeds = mode in (3, 4)
        # Simulate abrupt process exit without executing normal cleanup.
        if mode == 2:
            args = [sys.executable, "-B", __file__, "--worker", str(library), str(fd), str(at)]
            result = subprocess.run(args, pass_fds=(fd,), timeout=30)
            # A normal return means the selected boundary was never reached.
            if result.returncode != 77:
                raise ValueError(f"worker missed {at}")
        # A recoverable short write or interruption must finish successfully.
        elif attempt(lib, fd, at, mode) != succeeds:
            raise ValueError(f"unexpected publication result at {at}/{mode}")
        lib.rx_arm(0, 0)
        # At event nine the rename has succeeded but directory sync is pending.
        new = succeeds or at == 9
        expected = b"b" if new else b"a"
        generation = 2 if new else 1
        # The probe checks both the exact head and the immutable intent.
        if not lib.rx_publish(fd, anchor, False, generation, expected, 1, None, 0, False):
            raise ValueError(f"reopen failed at {at}/{mode}")
    # Release the parent before removing the fault fixture.
    finally:
        os.close(fd)


def run(level):
    """Exercise reopen syncs, log writes, log sync, tip write, sync, rename and directory sync."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        library = instrument(Path(tmp), level)
        lib = bind(library)
        # The three write sites also exercise interruption, short writes and stalls.
        for at in range(1, 10):
            modes = (1, 2, 3, 4, 5) if at in (3, 4, 6) else (1, 2)
            # Isolate each outcome so a prior test cannot repair its input.
            for mode in modes:
                with tempfile.TemporaryDirectory(dir=tmp) as case:
                    check(lib, library, Path(case), at, mode)


# Child mode exits from inside the selected native call.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--level", choices=("0", "3"))
    group.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    # Only the parent compiles the instrumented verification library.
    if args.worker:
        path, descriptor, event = args.worker
        attempt(bind(path), int(descriptor), int(event), 2)
        raise ValueError("missed crash boundary")
    # The normal invocation runs all cases.
    else:
        run("-O" + args.level)
