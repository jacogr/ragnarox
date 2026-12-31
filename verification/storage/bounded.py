#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify old bounded readers across publication, damage and descriptor release."""

import argparse
import ctypes as c
import os
from pathlib import Path
import tempfile

from checkpoint import BUILD
from payload import verify


def check(ok):
    """Stop on the first unexpected native result."""
    # Fail on the first rejected operation.
    if not ok:
        raise ValueError("unexpected bounded reader result")


def run(level):
    """Pin one descriptor per version, then damage a later payload."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = verify.build_library(root, Path(__file__).with_suffix(".xlls"), [], level=level)
        ptr, size, flag = c.c_void_p, c.c_uint64, c.c_bool
        lib.rx_probe_size.restype = size
        lib.rx_init.argtypes = [c.c_int]
        lib.rx_publish.argtypes = [c.c_int, ptr, flag, size, ptr, size, ptr, size, flag]
        lib.rx_pin.argtypes = [ptr, c.c_int, size, size, size]
        lib.rx_lookup.argtypes = [ptr, ptr, size]
        lib.rx_drop.argtypes = lib.rx_fenced.argtypes = [ptr]
        # All checks other than allocation size use boolean results.
        for call in (lib.rx_init, lib.rx_publish, lib.rx_pin, lib.rx_lookup, lib.rx_drop, lib.rx_fenced):
            call.restype = flag
        old, new, bad = (c.create_string_buffer(lib.rx_probe_size()) for _ in range(3))
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        # Keep the parent live across exclusive opens and independent pins.
        try:
            check(lib.rx_init(fd))
            check(lib.rx_publish(fd, None, False, 0, None, 0, b"old", 3, True))
            check(not lib.rx_pin(bad, fd, 1, 128, 512))
            check(not lib.rx_pin(bad, fd, 8, 9, 512))
            check(not lib.rx_pin(bad, fd, 8, 128, 1))
            check(lib.rx_pin(old, fd, 2, 10, 512))
            check(lib.rx_publish(fd, None, False, 1, b"old", 3, b"new", 3, True))
            check(lib.rx_pin(new, fd, 3, 14, 512))
            check(lib.rx_lookup(old, b"old", 3))
            check(lib.rx_lookup(new, b"new", 3))
            path = root / "db/log"
            with path.open("r+b") as f:
                f.seek(-1, os.SEEK_END)
                f.write(b"x")
            check(not lib.rx_lookup(new, b"new", 3))
            check(lib.rx_fenced(new))
            check(not lib.rx_pin(bad, fd, 8, 128, 512))
            check(lib.rx_lookup(old, b"old", 3))
            check(lib.rx_drop(new))
            check(lib.rx_drop(old))
            check(not lib.rx_lookup(old, b"old", 3))
            check(not lib.rx_drop(old))
        # Release the parent after all descriptor lifetime checks.
        finally:
            os.close(fd)


# Real file probes remain opt-in.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    run("-O" + parser.parse_args().level)
