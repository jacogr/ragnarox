#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline RXD1 transaction checks with optional pinned SQLite comparison."""

import argparse
import ctypes as c
from pathlib import Path
import tempfile

from resident import ROOT, Owner, ZERO, bind, build_library, digest, encode, le, require, tip, unchanged

REFUSED, MATCH, NEEDS_INITIAL = range(3)
CLOCK = le(12345)
TAGGED = CLOCK + b"RXJ1" + b"fixture"
BASE = [(b"M", b"unchanged", False), (b"RXN1", digest(b"position"), False)]


def library(directory, sql):
    """Keep the default native check free of SQL and signing providers."""
    flags = ["-Dprofile_sqlite"] if sql else []
    objects = (ROOT / "build/storage/sqlite3.o",) if sql else ()
    lib = bind(build_library(directory, Path(__file__).with_suffix(".xlls"), flags,
                             level="-O3", libraries=objects))
    ptr, n = c.c_void_p, c.c_uint64
    lib.rx_binding.argtypes = [ptr, ptr, n, n, c.c_bool, c.c_uint8, ptr]
    lib.rx_binding.restype = c.c_uint8
    # The optional reference uses only the existing project adapter.
    if sql:
        lib.rx_binding_open.argtypes = [ptr, ptr, n, c.c_bool]
        lib.rx_binding_close.argtypes = [ptr]
        lib.rx_binding_open.restype = lib.rx_binding_close.restype = c.c_bool
    return lib


def call(owner, rev, suffix, want, *, ensure=False, fault=0, writes=0, address=0):
    """Check observable decisions, transaction mode and balanced completion."""
    layout = bytes([address]) * 2428 + suffix
    trace = (c.c_uint64 * 5)()
    actual = owner.lib.rx_binding(owner.p, layout, len(layout), rev, ensure, fault, trace)
    writer = int(ensure and rev == 1)
    expected = [1 - writer, writer, int(rev != 0 and fault != 1), writes, int(fault != 1)]
    # The driver's listener-only layout never enters the binding transaction.
    if len(suffix) < 8:
        expected = [0] * 5
    require(actual == want and list(trace) == expected, (actual, want, list(trace), expected))


def exercise(lib, root, sql, prior, suffix, lost=False):
    """Inspect an independent snapshot and recheck inside the authorized writer."""
    owner = Owner(lib, root)
    path = bytes(root / "test.sqlite")
    batches = []

    def head():
        """Derive the expected controller pin from successful physical writes."""
        result, end = ZERO, 0
        # The fixture has one seed transaction and at most one immutable insertion.
        for i, batch in enumerate(batches, 1):
            payload = encode(batch)
            end += 213 + len(payload)
            result = tip(i, end, result[-32:], payload)
        return result

    def open_store(inspect=False):
        """Reopen the same evidence, never supplying a writer to native inspection."""
        # The reference adapter obtains query_only from its read transaction.
        if sql:
            require(lib.rx_binding_open(owner.p, path, len(path) + 1, not batches), "open")
        # Use a new native lease each time the controller releases the gate.
        else:
            owner.open(head(), create=not batches, limits=(4096, 8, 0 if inspect else 1024), inspect=inspect)

    def close_store():
        """Check exact visible rows and release the current adapter."""
        owner.verify({k: v for tx in batches for k, v, _ in tx})
        # SQLite close must succeed even after an injected error.
        if sql:
            require(lib.rx_binding_close(owner.p), "close")
        # Compare the native tip on every handoff.
        else:
            owner.close()
            require((root / "db/tip").read_bytes() == head(), "unexpected publication")

    open_store()
    seed = BASE if prior is None else BASE + [(b"RXD1", prior, False)]
    require(owner.put(seed) == len(seed), "seed")
    batches.append(seed)
    close_store()
    match = prior == digest(suffix)
    with unchanged(root):
        open_store(True)
        call(owner, 1, suffix, NEEDS_INITIAL if prior is None else int(match))
        call(owner, 2, suffix, int(match))
        call(owner, 2, suffix, int(match), ensure=True)
        # Revision one still requests a writer even for a matching binding.
        if not sql:
            trace = (c.c_uint64 * 5)()
            layout = bytes(2428) + suffix
            decision = lib.rx_binding(owner.p, layout, len(layout), 1, True, 0, trace)
            require(decision == REFUSED and list(trace) == [0, 1, 0, 0, 0], "no promotion")
        call(owner, 0, suffix, REFUSED)
        call(owner, 1, suffix, REFUSED, fault=1)
        call(owner, 1, suffix, REFUSED, fault=2)
        call(owner, 1, suffix, REFUSED, fault=4)
        call(owner, 1, b"", REFUSED)
        call(owner, 1, CLOCK[:-1], REFUSED)
        # Replacing endpoints leaves every byte of the bound suffix intact.
        if match:
            call(owner, 1, suffix, MATCH, address=99)
            call(owner, 2, le(12346) + suffix[8:], REFUSED)
            call(owner, 2, suffix + b"x", REFUSED)
            # Changing just the final byte leaves the tagged length and epoch intact.
            if suffix == TAGGED:
                call(owner, 2, suffix[:-1] + b"X", REFUSED)
        close_store()

    open_store()
    call(owner, 2, suffix, int(match), ensure=True)
    call(owner, 1, suffix, REFUSED, ensure=True, fault=1)
    call(owner, 1, suffix, REFUSED, ensure=True, fault=2)
    # A previous NeedsInitial decision never authorizes a stale insertion.
    if prior is None:
        call(owner, 1, suffix, REFUSED, ensure=True, fault=3, writes=1)
        other = le(12346) + suffix[8:]
        call(owner, 1, other, int(not lost), ensure=True, fault=4 if lost else 0, writes=1)
        batches.append([(b"RXD1", digest(other), False)])
        close_store()
        open_store()
        call(owner, 1, suffix, REFUSED, ensure=True)
        call(owner, 1, other, MATCH, ensure=True)
    # A matching or malformed row cannot be overwritten.
    else:
        call(owner, 1, suffix, int(match), ensure=True)
        call(owner, 1, suffix, REFUSED, ensure=True, fault=4)
    close_store()


def run(sql):
    """Use a fresh physical store for every initial row shape."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        folder = Path(directory)
        lib = library(folder, sql)
        cases = [(None, CLOCK, False), (None, TAGGED, True), (digest(CLOCK), CLOCK, False),
                 (digest(TAGGED), TAGGED, False), (bytes(32), CLOCK, False)]
        # Keep the shared bytes identical to catch accidental prefix comparisons.
        exact = digest(CLOCK)
        cases.extend((value, CLOCK, False) for value in (b"", exact[:-1], exact + b"x"))
        # Isolate all damaged stores from positive controls.
        for i, case in enumerate(cases):
            root = folder / str(i)
            root.mkdir()
            exercise(lib, root, sql, *case)
        print("verified RXD1 inspection and fresh binding", "SQLite" if sql else "native")


# Keep the current adapter as an optional independent reference.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite", action="store_true", help="also check the pinned SQLite adapter")
    options = parser.parse_args()
    run(False)
    # Native verification remains usable after retiring the reference.
    if options.sqlite:
        run(True)
