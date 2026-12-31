#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Migrate disposable copies of stopped public Tiny archives and verify native recovery."""

import argparse
from collections import defaultdict
import ctypes as c
import os
from pathlib import Path
import tempfile

from admission import BUILD, PROFILE, Span, bridge, natural, opened, transaction
from migration import migrate
from restart import GENESIS, inspect, read_stopped, record
from restart_votes import require, sealed


def snapshots(lib, run, rows, summary):
    """Check both heads and recover every retained posterior through the native API."""
    history = summary["history"]
    targets = [summary["best"], summary["finalized"], *history]
    fields = [bytes.fromhex(value) for h in targets for value in (h, history[h]["root"])]
    spans = (Span * len(fields))(*(Span(v, len(v)) for v in fields))
    eligible = sealed(rows[b"M"])[172]
    require(lib.rx_archive(run, len(rows), summary["revision"], eligible, spans, len(history)), "heads or history")
    # Include siblings even if neither active head points to them.
    for name in history:
        target = bytes.fromhex(name)
        link = sealed(rows[b"H" + target])
        state, wire, sealer, facts = record(rows[b"B" + target], link[64:], target, link[:32], target == GENESIS)
        raw = link[:32] + natural(len(state)) + b"".join(k + natural(len(v)) + v for k, v in state.items())
        chain = []
        cursor = name
        # The independent restart verifier already checked the complete parent order.
        while cursor is not None:
            chain.append(sealed(rows[b"H" + bytes.fromhex(cursor)])[64:])
            cursor = history[cursor]["parent"]
        transaction(lib, run, [wire, raw, sealer, facts, *chain], False, True)


def exercise(lib, directory, level):
    """Never pass the operator's database path to a migration worker."""
    rows, original = read_stopped(directory, include_file=True)
    summary = inspect(rows, level)
    space = len(rows), 213 + sum(len(k) + len(v) + 64 for k, v in rows.items())
    identity = os.urandom(32) + GENESIS + PROFILE + bytes(1)
    times = defaultdict(list)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        db = Path(tmp)
        source = db / "rx.db"
        source.write_bytes(original)
        with opened(lib, False, False, db, identity, [], times) as src:
            parent = os.open(db, os.O_RDONLY | os.O_DIRECTORY)
            # Retry a refused profile and two short allocations before publication.
            try:
                migrate(lib, src, parent, False, identity, *space)
            # Recovery must obtain new descriptors after migration.
            finally:
                os.close(parent)
        require(source.read_bytes() == original, "SQLite input changed")
        with opened(lib, True, False, db, identity, [], times, space=space) as run:
            scratch = c.create_string_buffer(max(map(len, rows.values())))
            meta = rows[b"M"]
            # The same handle must recover immediately from a one-byte-short read.
            for size, expected in ((len(meta), True), (len(meta) - 1, False), (len(meta), True)):
                require(lib.rx_exact(run, b"M", 1, meta, size, scratch) == expected, "metadata retry")
            # Include signing, evidence and custody bytes without inferring their semantics.
            for key, value in rows.items():
                require(lib.rx_exact(run, key, len(key), value, len(value), scratch), "row mismatch")
            snapshots(lib, run, rows, summary)
    print(level, directory, len(rows), "rows", len(summary["history"]), "versions", flush=True)


def check(directories, level):
    """Build the linked offline bridge once per optimization level."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), "-O" + level, Path(__file__).with_suffix(".xlls"))
        ptr, size, flag = c.c_void_p, c.c_uint64, c.c_bool
        lib.rx_copy.argtypes = [ptr, flag, flag, c.c_int, ptr, ptr, size, ptr, size]
        lib.rx_archive.argtypes = [ptr, size, size, flag, ptr, size]
        lib.rx_exact.argtypes = [ptr, ptr, size, ptr, size, ptr]
        lib.rx_copy.restype = lib.rx_exact.restype = lib.rx_archive.restype = flag
        # Each archive receives a separate random instance and a private directory.
        for directory in directories:
            exercise(lib, directory, level)


# Require explicit stopped input directories even for the public fixture.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+")
    parser.add_argument("--level", required=True, choices=["0", "3"])
    args = parser.parse_args()
    check(args.directories, args.level)
