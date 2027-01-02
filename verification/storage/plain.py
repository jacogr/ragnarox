#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline existing-only checks for the ordinary Tiny genesis archive."""

import argparse
import ctypes as c
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile

from purpose import ROOT, TINY, profile
from resident import build_library, digest, le, require

sys.path.insert(0, str(ROOT / "verification/node"))
from native_start import anchor, contents, expected, history, seal


def bounds(lib):
    """Test exact limits and refuse unsigned wrap before allocation."""
    out = (c.c_uint64 * 3)()
    lib.rx_bounds.argtypes = [c.c_uint64, c.c_uint64, c.c_void_p]
    lib.rx_bounds.restype = c.c_bool
    require(lib.rx_bounds(65531, 416, out) and list(out) == [66576, 67002, 6], "maximum")
    # Leave existing caller values untouched on every refusal.
    for r, h in ((0, 0), (1, 0), (10, 11), (65532, 416), (65531, 417), (-1, 1), (-1, -1)):
        require(not lib.rx_bounds(r, h, out) and list(out) == [66576, 67002, 6], "invalid width")


def synthetic():
    """Exercise exact maximum physical widths without node signer build dependencies."""
    header = bytes(range(208)) * 2
    genesis = digest(header)
    record = seal(b"RXB1" + TINY[:8] + genesis + bytes(65531 - 44 - 32))
    index = b"I" + le(0)
    catalog = b"RXM1" + TINY + le(1) + le(1) + le(0) + genesis * 3 + b"\x01"
    rows = [(b"T", seal(le(0)), False), (b"B" + genesis, record, False),
            (b"H" + genesis, seal(bytes(32) + record[-32:] + header), False),
            (index, seal(index + genesis), False), (b"M", seal(catalog), True)]
    return record, rows, [(b"RXN1", digest(b"RXN1\0" + record), False)]


def check(lib, root, fixture):
    """Verify independently serialized operations with a locally held instance."""
    ptr, size = c.c_void_p, c.c_uint64
    run = lib.rx_plain
    run.argtypes = [c.c_int, ptr, ptr, ptr, size, ptr, size, size, size, c.c_bool]
    run.restype = c.c_int64
    record, rows, marker = fixture
    config = b"RXN1\0" + record
    binding = digest(config)
    header = rows[2][1][64:-32]
    genesis = digest(header)
    identity = digest(b"instance") + genesis + profile(TINY, 1, binding) + bytes(1)
    head, log = history(identity, [rows, marker])
    require(len(log) == len(record) + len(header) + 1055, "exact size")
    db = root / "db"

    def attempt(want=False, capacity=len(log), count=6, fault=False, pin=binding):
        """Detect changed evidence and leaked locks on every path."""
        before = contents(root)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            result = run(fd, genesis, pin, record, len(record), header, len(header), capacity, count, fault)
        finally:
            os.close(fd)
        require(result == int(want) and before == contents(root), ("admission", result, want))

    def install(pair):
        """Replace only the disposable candidate between attempts."""
        tip, data = pair
        (db / "tip").write_bytes(tip)
        (db / "log").write_bytes(data)

    attempt()
    db.mkdir()
    (db / "lock").touch()
    install((head, log))
    attempt(True)
    attempt(True, fault=True)
    attempt(capacity=len(log) - 1)
    attempt(count=5)
    attempt(pin=digest(b"RXN1\1" + record))
    # Neither a busy root nor a busy gate permits admission.
    for path in (root, db / "lock"):
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            attempt()
        finally:
            os.close(fd)
    (db / "pending").touch()
    attempt()
    (db / "pending").unlink()
    # Corruption, partial initialization, extra generations and staged tails stay intact.
    for pair in ((head, log + b"x"), (head, log[:-1]), (head[:-1], log),
                 (head, log[:-1] + bytes([log[-1] ^ 1])), history(identity, [rows]),
                 history(identity, [rows, marker, [(b"RXN1", binding, True)]])):
        install(pair)
        attempt()
    # Rebuild checksums even for invalid mode, purpose, genesis or geometry.
    for raw in (identity[:-1] + b"\x02", identity[:-1] + b"\x01",
                identity[:64] + profile(TINY, 2, binding) + bytes(1),
                identity[:64] + sha256(TINY).digest() + bytes(1),
                identity[:32] + bytes(32) + identity[64:]):
        install(history(raw, [rows, marker]))
        attempt()
    # Preserve total length while changing boundaries or physical history.
    for batches in ([rows[:4], rows[4:] + marker], [rows[::-1], marker],
                    [rows, [(b"RXN1", bytes(32), False)]],
                    [rows, [(b"RXD1", binding, False)]]):
        install(history(identity, batches))
        attempt()
    # Exercise every mutation flag and key, including the sole catalog upsert.
    for i, (key, value, flag) in enumerate(rows + marker):
        variants = [(key, value, not flag), (b"!" + key[1:], value, flag)]
        # Substitute canonical payload bytes while preserving framing.
        if i in (1, 2):
            variants.append((key, bytes(len(value)), flag))
        # Change only one operation per independently sealed candidate.
        for variant in variants:
            altered = rows + marker
            altered[i] = variant
            install(history(identity, [altered[:5], altered[5:]]))
            attempt()
    # An internally consistent different instance is valid under local trust.
    install(history(bytes(32) + identity[32:], [rows, marker]))
    attempt(True)
    install((head, log))
    attempt(True)


# Run only disposable local fixtures with optimized code.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", action="store_true", help="also use the built public node fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        folder = Path(directory)
        library = build_library(folder, Path(__file__).with_suffix(".xlls"), [], level="-O3")
        bounds(library)
        archive = folder / "native"
        archive.mkdir()
        check(library, archive, synthetic())
        # Only the public anchor generator requires the node fixture binaries.
        if args.public:
            real = folder / "public"
            real.mkdir()
            record = anchor()
            check(library, real, (record, *expected(b"RXN1\0" + record)))
    print("verified plain Tiny bounds, read-only lifecycle and exact two-transaction replay")
