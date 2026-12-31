#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Interrupt offline migration of a real genesis archive and check both stores."""

import argparse
import ctypes as c
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from faults import BUILD, instrument
from matched import PROFILE


def bind(library):
    """Describe both worker and independent recovery entry points."""
    lib = c.CDLL(str(library))
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_interrupt.argtypes = [ptr, size, c.c_int, ptr, size, c.c_int]
    lib.rx_recover_copy.argtypes = [c.c_int, ptr, c.c_bool, ptr, size]
    lib.rx_interrupt.restype = lib.rx_recover_copy.restype = c.c_bool
    return lib


def attempt(lib, path, parent, identity, at, mode):
    """Arm exactly one syscall during the locked copy and readback."""
    name = bytes(path) + bytes(1)
    return lib.rx_interrupt(name, len(name), parent, identity, at, mode)


def verify_case(library, lib, source, config, at, mode, root):
    """Reopen under a new lock even after abrupt worker exit."""
    identity = os.urandom(32) + config[17:49] + PROFILE + bytes(1)
    parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    # A worker inherits only the candidate directory descriptor.
    try:
        # Process exit bypasses all normal cleanup.
        if mode == 2:
            args = [sys.executable, "-B", __file__, "--worker", str(library), str(source),
                    str(parent), identity.hex(), str(at)]
            worker = subprocess.run(args, pass_fds=(parent,), timeout=30)
            # Ordinary return would indicate a missed injection.
            if worker.returncode != 77:
                raise ValueError(f"unreached event {at}")
        # A forced syscall error must never acknowledge a verified copy.
        elif attempt(lib, source, parent, identity, at, mode):
            raise ValueError(f"unexpected success at {at}")
        # Rename precedes directory sync and both readback barriers.
        if not lib.rx_recover_copy(parent, identity, at >= 9, config, len(config)):
            raise ValueError(f"ambiguous recovery at {at}/{mode}")
    # Release the directory before discarding the private fixture.
    finally:
        os.close(parent)


def run(binary, configs, level):
    """Use one quiescent source for all interrupted migration attempts."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        library = instrument(root, level, Path(__file__).with_suffix(".xlls"), (BUILD / "storage/sqlite3.o",))
        lib = bind(library)
        original = root / "node"
        original.mkdir(mode=0o700)
        config = (configs / "0.rxn").resolve()
        subprocess.run([binary.resolve(), "init", original, config], env={"PATH": ""}, check=True, timeout=10)
        source = original / "node.sqlite"
        before = source.read_bytes()
        lock = os.open(original, os.O_RDONLY | os.O_DIRECTORY)
        # Exclude another node while the workers read the source.
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Two admission syncs, seven publication events and two readback syncs.
            for at in range(1, 12):
                # Exercise a returned error and abrupt exit independently.
                for mode in (1, 2):
                    with tempfile.TemporaryDirectory(dir=root) as case:
                        verify_case(library, lib, source, config.read_bytes(), at, mode, Path(case))
                    # The authoritative SQLite archive must remain byte-identical.
                    if source.read_bytes() != before or list(original.iterdir()) != [source]:
                        raise ValueError(f"changed source at {at}/{mode}")
        # Release only after the last source comparison.
        finally:
            os.close(lock)


# Worker mode deliberately exits inside the selected native call.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--worker", nargs=5)
    group.add_argument("--probe", nargs=3, metavar=("BINARY", "CONFIGS", "LEVEL"))
    args = parser.parse_args()
    # Workers run only the selected interruptible native operation.
    if args.worker:
        shared, db, fd, identifier, event = args.worker
        attempt(bind(shared), Path(db), int(fd), bytes.fromhex(identifier), int(event), 2)
        raise RuntimeError("missed interrupt")
    # Only the parent instruments the offline bridge.
    else:
        binary, configs, level = args.probe
        # Match the two supported optimization levels.
        if level not in ("0", "3"):
            parser.error("expected level 0 or 3")
        run(Path(binary), Path(configs), "-O" + level)
