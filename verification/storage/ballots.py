# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent signed Tiny deliveries against a reopened native fork."""

import ctypes as c
from pathlib import Path
import sys

from fork_archive import damage, GENESIS, journal, seal
from history_model import selection
from prefix import le
from resident import Owner, bind, require
from restart import digest, read_native_stopped

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "verification/finality"))
from vote import View, views, message, ed25519


def exercise(image, root, store_id, txs, left, limits):
    """Compare every delivery revision and the full surviving wire sequence."""
    lib = bind(image)
    run = lib.rx_ballots
    run.argtypes = [c.c_void_p, *([c.c_uint64] * 4), c.c_bool, c.POINTER(View)]
    run.restype = c.c_uint64
    keys = ed25519(6, b"")[0]
    genesis = GENESIS
    counts = {}

    def call(path, script, args, append=None):
        """Reopen at an independent tip and authenticate every resulting byte."""
        owner = Owner(lib, path)
        owner.open(journal(store_id, script)[0], identity=store_id, limits=limits)
        result = run(owner.p, *args)
        # Only the six first deliveries should publish.
        if append:
            script.append(append)
        head, rows, log = journal(store_id, script)
        require(lib.state(owner.p, head, sum(map(len, script)), int(bool(append)), False), "receipt")
        owner.close()
        require(read_native_stopped(path, store_id=store_id, trusted_tip=head) == rows, "ballot rows")
        require((path / "db/log").read_bytes() == log, "ballot history")
        return result

    def signed(phase, voter, root, number=9):
        """Keep the same signed header and vary the posterior root."""
        body = message(genesis, 17, number, phase, voter, bytes(297), bytes([root]) * 32)
        return body + ed25519(1, body, first=voter)[1]

    def read(votes=(), commits=(), *, number=9, stale=False, cap=None, public=keys, path=root, script=txs):
        """Read with exact byte capacity unless explicitly shortened."""
        wires = (*votes, *commits)
        size = sum(map(len, wires)) if cap is None else cap
        return call(path, script, (number, len(votes), len(commits), size, stale,
                   views(public, genesis, *wires)))

    def put(wire, stale=False, delivery=None):
        """Open, deliver and close without sharing a handle with the next call."""
        append = None
        # The test script supplies slot and round independently of the decoded wire.
        if delivery:
            number, slot, revision = delivery
            prefix = b"L" + le(17) + le(number)
            ranks = counts.setdefault(number, bytearray(12))
            key = prefix + slot.to_bytes(2, "little") + bytes([ranks[slot]])
            replace = any(ranks)
            ranks[slot] += 1
            manifest = seal(prefix + digest(genesis + keys) + ranks)
            append = [(key, wire, False), (prefix, manifest, replace),
                      selection(revision, left, left, observed=4)]
        return call(root, txs, (0, 0, 0, 0, stale, views(keys, genesis, wire)), append)

    def expect(actual, expected):
        """Keep checks active under optimized Python."""
        # Wrong lengths and byte mismatches have a separate failure sentinel.
        if actual != expected:
            raise ValueError(f"expected revision {expected}, got {actual}")

    start = read()
    # A missing initial snapshot would make the rejection cases vacuous.
    if start != 21:
        raise ValueError("cannot read empty round")
    a, b, extra = (signed(1, 0, root) for root in range(3))
    c1, c2 = signed(2, 5, 0), signed(2, 5, 1)
    early, late = signed(1, 3, 0, 8), signed(1, 4, 0, 10)
    expect(put(signed(0, 0, 0)), 0)
    expect(put(a, True), 0)
    # Retain the first two targets and ignore verified excess deliveries.
    for wire, offset, delivery in (
            (late, 0, (10, 4, 22)), (c1, 1, (9, 11, 23)), (a, 2, (9, 0, 24)),
            (a, 3, None), (b, 3, (9, 0, 25)), (extra, 4, None),
            (c2, 4, (9, 11, 26)), (early, 5, (8, 3, 27)), (b, 6, None)):
        expect(put(wire, delivery=delivery), start + offset)
    bad = extra[:-1] + bytes([extra[-1] ^ 1])
    expect(put(bad), 0)
    votes, commits = (a, b), (c1, c2)
    expect(read(votes, commits), start + 6)
    expect(read((early,), number=8), start + 6)
    expect(read((late,), number=10), start + 6)
    expect(read(votes, commits, stale=True), 0)
    expect(read(votes, commits, cap=4 * len(a) - 1), 0)
    expect(read(votes, commits, public=keys[:32] + keys[64:96] + keys[32:64] + keys[96:]), 0)

    prefix = b"L" + le(17) + le(9)
    second = prefix + bytes([0, 0, 1])
    # Cover missing rows and counts, invalid signatures, duplicates and wrong phases.
    for index, (key, value) in enumerate(((second, None), (prefix, None), (second, bad),
                                          (second, a), (second, c1))):
        path = root.parent / f"ballot-{index}"
        edits = damage(path, store_id, txs, key, value)
        expect(read(votes, commits, path=path, script=edits), 0)
        expect(read(votes, commits), start + 6)
