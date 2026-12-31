#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Admit signed forks through the split adapter and verify ordinary snapshots."""

import argparse
from collections import defaultdict
import ctypes as c
from hashlib import blake2b
import json
import os
from pathlib import Path
import tempfile

from admission import BUILD, FULL, PROFILE, Output, bridge, load, opened, restore, transaction, verify


def wrap(lib, run, full, capacity, count):
    """Retain disjoint descriptor, payload and decoder buffers on the handle."""
    handle = c.create_string_buffer(lib.rx_segment_size())
    buffers = [c.create_string_buffer(capacity) for _ in range(3)]
    decoder = (Output * count)(), (verify.Entry * count)(), (c.c_uint64 * count)()
    run.segment = handle, buffers, decoder
    lib.rx_segment(run, handle, full, *buffers, capacity, *decoder, count)


def exercise(lib, directory, records, full, db):
    """Reconstruct every RXB1 through the same snapshot reader after reopen."""
    header = load(directory, 0, records[0])[0]
    identity = os.urandom(32) + blake2b(header, digest_size=32).digest() + (FULL if full else PROFILE) + bytes(1)
    sizes = [sum(lengths) + 2 * lengths[0] + 8192 for lengths, _ in records]
    space = 7 * len(records), sum(sizes)
    times = defaultdict(list)
    count = 0
    # Size reusable decode buffers from the authenticated captures.
    for index, record in enumerate(records):
        rows = {}
        restore(load(directory, index, record)[1], rows, False)
        count = max(count, len(rows))
    with opened(lib, True, True, db, identity, records, times, space=space) as run:
        wrap(lib, run, full, max(sizes), count)
        # Repeated import must compare the original unsplit checksum.
        for index, record in enumerate(records):
            parts = load(directory, index, record)
            transaction(lib, run, parts, full, False)
            transaction(lib, run, parts, full, False)
    with opened(lib, True, False, db, identity, records, times, space=space) as run:
        wrap(lib, run, full, max(sizes), count)
        # Query newest first so both branches are exercised before genesis.
        for index in reversed(range(len(records))):
            transaction(lib, run, load(directory, index, records[index]), full, True)


def run(directory, level, full):
    """Compile the native adapter and exercise every supplied family."""
    manifest = json.loads((directory / "records.json").read_text())
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level, Path(__file__).with_suffix(".xlls"))
        ptr, size = c.c_void_p, c.c_uint64
        lib.rx_segment_size.restype = size
        lib.rx_segment.argtypes = [ptr, ptr, c.c_bool, ptr, ptr, ptr, size, ptr, ptr, ptr, size]
        lib.rx_segment.restype = None
        # A family owns one independent full-mode log.
        for family, records in manifest.items():
            with tempfile.TemporaryDirectory(dir=BUILD) as db:
                exercise(lib, directory / family, records, full, Path(db))
                print(level, family, len(records), "verified", flush=True)


# Use the same signed capture manifest as the migration probe.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=["0", "3"])
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    run(args.directory, "-O" + args.level, args.full)
