# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise real proposal signing across SQLite reopen and uncertain responses."""

import argparse
from copy import copy
import ctypes as c
from pathlib import Path
import tempfile

from assemble import ROOT, HERE, native, linked, propose, fixture, ed25519, genesis, commitment
from assemble import View, views, verify, proof


def database(directory, level, n):
    """Build the isolated store for this profile."""
    paths = ("chain", "types", "codecs", "storage")
    imports = [arg for path in paths for arg in ("-I", f"rx-{path}={path}")]
    lib = verify.build_library(directory, HERE / "db.xlls", imports, level=level,
                               libraries=(ROOT / "build/storage/sqlite3.o",))
    fn = lib.rx_roundtrip
    fn.argtypes = [c.c_bool, c.c_bool, c.POINTER(View), c.POINTER(verify.Entry), c.c_void_p]
    fn.restype = c.c_bool
    raw = c.create_string_buffer(4 << 20)

    def store(path, engine, wire, insert=True):
        """Check exact signed bytes, facts and map against a freshly reopened snapshot."""
        fields = views(path, wire, engine.root, engine.sealer, engine.accumulated)
        rows = verify.array(sorted(engine.state.items()))
        # This fixed-size adapter accepts exactly the sixteen synthetic chapters.
        if len(rows) != 16:
            raise ValueError("unexpected state shape")
        # Every write starts a new SQLite connection.
        if insert and not fn(n == 1023, True, fields, rows, raw):
            raise ValueError("failed import")
        # Compare all map rows after closing and reopening the database.
        if not fn(n == 1023, False, fields, rows, raw):
            raise ValueError("failed reopen")

    return store


def exercise(out, engine, fn, store, n, keys, ed, ticket):
    """Test pending, completed and stale attempts in a single chain database."""
    state, _, _ = genesis(n, ticket, keys, ed)
    header = bytes(297)
    root = engine.start(header, state)
    path = bytes(out / ("ticket.db" if ticket else "fallback.db")) + bytes(1)
    store(path, engine, header)
    calls = []
    delayed = []

    def authorize(call, fields, index, domain, message):
        """Deliberately close and reopen across every external response."""
        # The trusted genesis initializes both heads at revision one.
        fields.extend([path, (1).to_bytes(8, "little"), b""])
        stale = fields.copy()
        stale[16] = (2).to_bytes(8, "little")
        # No signer can run against an unobserved selection revision.
        if call(5, stale):
            raise ValueError("accepted stale revision")
        substituted = fields.copy()
        substituted[2] = bytes(32)
        # Bind both the actual posterior root and the full signing digest.
        if call(5, substituted) or call(7, fields):
            raise ValueError("unbound reservation")
        status = call(5, fields)
        # Repeated requests return a pending token or the original wire.
        if status != bytes([1]):
            return status
        calls.append(index)
        fields[14], _ = proof(index, domain, message)
        # Simulate a lost response after the signer may already have signed.
        if call(5, fields) != bytes([2]):
            raise ValueError("uncertain request reopened")
        broken = fields.copy()
        broken[14] = bytes(96)
        # A bad provider result cannot be cached or clear a reservation.
        if call(6, broken) or call(5, fields) != bytes([2]):
            raise ValueError("accepted bad seal or cleared intent")
        trial = copy(engine)
        trial.state = engine.state.copy()
        trial.headers = engine.headers.copy()
        fields[17] = call(3, fields)
        after, posterior = trial.step(fields[17], index)
        # Import in isolation before committing the exact signed proposal.
        if posterior != commitment(list(after.items())):
            raise ValueError("private transition root mismatch")
        changed = fields.copy()
        changed[17] = fields[17][:-1]
        # Acceptance of different bytes cannot complete this proposal.
        if call(6, changed) or call(5, fields) != bytes([2]):
            raise ValueError("completed a different transition")
        # Leave the third slot pending across a head change.
        if index == 3:
            delayed.append((call, fields))
            return bytes([2])
        wire = call(6, fields)
        # The only cached value allowed is the exact verified block.
        if not wire.startswith(message + fields[14]) or call(5, fields) != wire:
            raise ValueError("inconsistent completed replay")
        return wire

    def sign(slot):
        """Use the original genesis snapshot until a proposal is imported."""
        return propose(fn, engine, n, slot, keys[32 * slot:32 * (slot + 1)], slot, guard=authorize)

    first = sign(1)
    # Reconstruct the same request after reopening without calling the signer.
    if sign(1) != first or calls != [1]:
        raise ValueError("duplicate signing")
    second = sign(2)
    # Repeated uncertain requests must still fail closed.
    if sign(3) != bytes([2]) or sign(3) != bytes([2]) or calls != [1, 2, 3]:
        raise ValueError("retried uncertain signer")
    # Proposal completion alone never advances the snapshot.
    if engine.state != state or engine.root != root or tuple(engine.headers) != (header,):
        raise ValueError("proposal changed parent")
    after, actual = engine.step(first, 1)
    # Recompute the root before handing an accepted block to persistence.
    if actual != commitment(list(after.items())):
        raise ValueError("wrong first posterior")
    store(path, engine, first)
    engine.start(header, state)
    store(path, engine, header, insert=False)
    late, response = delayed[0]
    # Even a valid response cannot complete after another block changes heads.
    if late(6, response):
        raise ValueError("completed a stale intent")
    # Any newly imported block invalidates the old eligible revision.
    if sign(1) or sign(2) or sign(3) or calls != [1, 2, 3]:
        raise ValueError("released stale proposal")
    # A previously completed sibling is independently importable as history.
    sibling, actual = engine.step(second, 2)
    # Check the competing fork separately against the original parent.
    if actual != commitment(list(sibling.items())):
        raise ValueError("wrong sibling posterior")
    store(path, engine, second)


def main():
    """Run separately per capacity using only public test identities."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("profile", choices=["tiny", "full"])
    args = parser.parse_args()
    n = 6 if args.profile == "tiny" else 1023
    keys = fixture(n)["keys"]
    ed, _ = ed25519(n, b"")
    # No database or native library is shared between optimization levels.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            (out / "author").mkdir()
            (out / "storage").mkdir()
            fn = linked(out / "author", args.root, level, n, durable=True)
            engine = native(out, args.root, level, full=n == 1023)
            store = database(out / "storage", level, n)
            # Exercise each schedule with its own immutable genesis.
            for ticket in (False, True):
                exercise(out, engine, fn, store, n, keys, ed, ticket)
            print(level, n, "durable authoring passed")


# Avoid opening databases on import.
if __name__ == "__main__":
    main()
