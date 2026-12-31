#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise real native barriers, exact tip selection and verified reopen."""

import argparse
import ctypes as c
from hashlib import blake2b
import os
from pathlib import Path
import struct
import tempfile

from checkpoint import BUILD
from payload import verify


def digest(raw):
    """Match the native header and payload commitment."""
    return blake2b(raw, digest_size=32).digest()


def header(generation, end, previous, payload):
    """Independently encode the zero-identity full-mode fixture."""
    fields = b"RXT1" + bytes(97) + struct.pack("<QQ", generation, end) + previous + digest(payload)
    return fields + digest(fields)


def operation(key, value, replace):
    """Encode an insert or replacement with exact byte counts."""
    return bytes([replace]) + struct.pack("<Q", len(key)) + key + struct.pack("<Q", len(value)) + value


def bridge(out, level):
    """Bind the host-facing native create and locked transaction probes."""
    lib = verify.build_library(out, Path(__file__).with_suffix(".xlls"), [], level=level)
    ptr, size, flag = c.c_void_p, c.c_uint64, c.c_bool
    lib.rx_init.argtypes = [c.c_int]
    lib.rx_publish.argtypes = [c.c_int, ptr, flag, size, ptr, size, ptr, size, flag]
    lib.rx_init.restype = lib.rx_publish.restype = flag
    return lib


def exercise(lib, parent, db):
    """Corrupt only the private fixture and verify every reopen result."""
    tip, log, pending = db / "tip", db / "log", db / "pending"
    zero = header(0, 0, bytes(32), b"")
    # Explicit creation must produce the independently derived anchor.
    if not lib.rx_init(parent) or tip.read_bytes() != zero or log.read_bytes():
        raise ValueError("invalid initial store")

    def check(expected, generation, before=b"", after=None, anchor=None, light=False):
        """Check recovery and an optional transaction under one lock."""
        value = after or b""
        ok = lib.rx_publish(parent, anchor, light, generation, before, len(before),
                            value, len(value), after is not None)
        # A negative case must not be interpreted as a successful empty read.
        if ok != expected:
            raise ValueError(f"unexpected result at generation {generation}")

    a, b = b"one\0", b"two"
    first = operation(b"intent", b"reserved", False) + operation(b"head", a, True)
    one = header(1, 213 + len(first), zero[-32:], first)
    prefix = one + first
    check(True, 0, after=a)
    # Check every byte of the first committed extent.
    if tip.read_bytes() != one or log.read_bytes() != prefix:
        raise ValueError("first transaction mismatch")
    check(True, 1, a, anchor=one)
    check(False, 1, a, light=True)
    second = operation(b"head", b, True)
    two = header(2, len(prefix) + 213 + len(second), one[-32:], second)
    complete = prefix + two + second
    log.write_bytes(complete + bytes(4096))
    pending.write_bytes(two)
    check(True, 1, a)
    # Reopen cannot promote the pending tip or edit the uncommitted suffix.
    if tip.read_bytes() != one or log.read_bytes() != complete + bytes(4096):
        raise ValueError("read-only recovery changed the store")
    check(True, 1, a, b, one)
    # Publication must discard only the old tail and replace the pending name.
    if tip.read_bytes() != two or log.read_bytes() != complete or pending.exists():
        raise ValueError("second transaction mismatch")
    check(True, 2, b, anchor=one)
    check(True, 2, b, anchor=two)
    tip.write_bytes(one)
    check(False, 1, a, anchor=two)
    tip.write_bytes(two)
    conflict = header(1, len(prefix), zero[-32:], bytes(len(first)))
    check(False, 2, b, anchor=conflict)
    # Include corrupt history hidden by a later successful replacement.
    for offset in (0, 213, len(prefix) - 1, len(prefix), len(complete) - 1):
        damaged = bytearray(complete)
        damaged[offset] ^= 1
        log.write_bytes(damaged)
        check(False, 2, b)
    log.write_bytes(complete[:-1])
    check(False, 2, b)
    log.write_bytes(complete)
    check(True, 2, b)


def run(level):
    """Use a fresh private directory and close the parent on every exit."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = bridge(root, level)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        # Preserve the parent descriptor across all reopen attempts.
        try:
            exercise(lib, fd, root / "db")
        # Close the directory after the last recovery attempt.
        finally:
            os.close(fd)


# Keep real filesystem verification outside the fast tests.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    run("-O" + parser.parse_args().level)
