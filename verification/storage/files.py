#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check exclusive file creation, contention and identity in a private directory."""

import argparse
import ctypes as c
import fcntl
import os
from pathlib import Path
import tempfile

from checkpoint import BUILD
from payload import verify


def run(level):
    """Probe the real host primitives without touching any existing store."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = verify.build_library(root, Path(__file__).with_suffix(".xlls"), [], level=level)
        # Bind the same descriptor and single component for both calls.
        for call in (lib.rx_create, lib.rx_probe):
            call.argtypes = [c.c_int, c.c_char_p, c.c_uint64]
            call.restype = c.c_bool
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        # Keep the parent pinned through every attempt.
        try:
            def check(call, expected, name=b"db\0"):
                """Require an exact outcome, even under optimized Python."""
                # A failed positive probe must stop verification.
                if call(parent, name, len(name)) != expected:
                    raise ValueError(f"{call.__name__} {name!r} expected {expected}")

            # Invalid names must not access the parent namespace.
            for name in (b"", b"\0", b".\0", b"..\0", b"a/b\0", b"a\0b\0", b"db"):
                check(lib.rx_create, False, name)
            check(lib.rx_probe, False)
            check(lib.rx_create, True)
            check(lib.rx_create, False)
            check(lib.rx_probe, True)
            db = root / "db"
            tip = db / "tip"
            raw = tip.read_bytes()
            # Contention must survive replacement of the tip inode.
            with (db / "lock").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                check(lib.rx_probe, False)
                (db / "next").write_bytes(raw)
                (db / "next").replace(tip)
                check(lib.rx_probe, False)
            check(lib.rx_probe, True)
            # Refuse damaged or absent members without reinitializing.
            for damaged in (raw[:-1], raw + bytes(1), bytes(len(raw))):
                tip.write_bytes(damaged)
                check(lib.rx_probe, False)
            tip.write_bytes(raw)
            # Move one member aside at a time and verify it stays absent.
            for name in ("lock", "tip", "log"):
                member = db / name
                saved = db / "saved"
                member.rename(saved)
                check(lib.rx_probe, False)
                # Reopening must never recreate a missing member.
                if member.exists():
                    raise ValueError("unexpected recreation")
                member.symlink_to(saved)
                check(lib.rx_probe, False)
                member.unlink()
                os.mkfifo(member)
                check(lib.rx_probe, False)
                member.unlink()
                saved.rename(member)
            check(lib.rx_probe, True)
        # Release the parent even when a namespace probe fails.
        finally:
            os.close(parent)


# Real barriers and filesystem mutations are opt-in only.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    run("-O" + parser.parse_args().level)
