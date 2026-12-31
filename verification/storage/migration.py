#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline copy and independent signed snapshot checks using admission captures."""

import argparse
from collections import defaultdict
import ctypes as c
from hashlib import blake2b, sha256
import json
import os
from pathlib import Path
import tempfile

from admission import BUILD, FULL, PROFILE, bridge, load, opened, transaction


def migrate(lib, src, parent, full, identity, count, capacity):
    """Retry after exhausted scratch and reject reuse of a committed candidate."""
    rows = c.create_string_buffer(count * lib.rx_row_size())
    space = c.create_string_buffer(capacity)

    def attempt(create, limit, size, mode=full):
        """Keep the original locked identity across independent opens."""
        return lib.rx_copy(src, mode, create, parent, identity, rows, limit, space, size)

    # Refuse the wrong profile even when all other inputs match.
    if attempt(True, count, capacity, not full):
        raise ValueError("accepted mismatched catalog")
    # Fail after staging some rows and leave generation zero reusable.
    if attempt(False, 1, capacity) or attempt(False, count, 512):
        raise ValueError("accepted insufficient scratch")
    # A complete retry must publish exactly once.
    if not attempt(False, count, capacity) or attempt(False, count, capacity):
        raise ValueError("migration or destination reuse check failed")


def exercise(lib, directory, records, full, db):
    """Compare every recovered fork with the signed source and preserve SQLite."""
    header = load(directory, 0, records[0])[0]
    identity = os.urandom(32) + blake2b(header, digest_size=32).digest() + (FULL if full else PROFILE) + bytes(1)
    capacity = sum(sum(sizes) + 2 * sizes[0] + 4096 for sizes, _ in records)
    space = (5 * len(records) + 2, capacity)
    times = defaultdict(list)
    source = db / "rx.db"
    with opened(lib, False, True, db, identity, records, times, space=space) as run:
        # Store all signed versions before beginning the offline copy.
        for index, record in enumerate(records):
            transaction(lib, run, load(directory, index, record), full, False)
        # Exercise additional rows with arbitrary bytes and empty values.
        if not lib.rx_extra(run):
            raise ValueError("opaque row write failed")
        before = sha256(source.read_bytes()).digest()
        parent = os.open(db, os.O_RDONLY | os.O_DIRECTORY)
        # Release the directory even if the native migration fails.
        try:
            migrate(lib, run, parent, full, identity, *space)
        # Close the directory after failed attempts as well.
        finally:
            os.close(parent)
    # Copying must leave the entire source unchanged.
    if sha256(source.read_bytes()).digest() != before:
        raise ValueError("SQLite source changed")
    with opened(lib, True, False, db, identity, records, times, space=space) as run:
        # Reopen by path and recompute every root, including the anchor.
        for index, record in enumerate(records):
            transaction(lib, run, load(directory, index, record), full, True)


def run(directory, level, full):
    """Build the linked probe once and migrate each family independently."""
    manifest = json.loads((directory / "records.json").read_text())
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level, Path(__file__).with_suffix(".xlls"))
        ptr, flag, size = c.c_void_p, c.c_bool, c.c_uint64
        lib.rx_copy.argtypes = [ptr, flag, flag, c.c_int, ptr, ptr, size, ptr, size]
        lib.rx_extra.argtypes = [ptr]
        lib.rx_extra.restype = lib.rx_copy.restype = flag
        # Keep databases isolated even if two families share an anchor.
        for family, records in manifest.items():
            with tempfile.TemporaryDirectory(dir=BUILD) as db:
                exercise(lib, directory / family, records, full, Path(db))
                print(level, family, len(records), "verified", flush=True)


# Require a capture manifest from the signed admission probe.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=["0", "3"])
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    run(args.directory, "-O" + args.level, args.full)
