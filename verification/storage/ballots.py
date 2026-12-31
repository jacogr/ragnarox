# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent signed Tiny deliveries against a reopened native fork."""

import ctypes as c
from hashlib import blake2b
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "verification/finality"))
from vote import View, views, message, ed25519


def damage(image, path, sql):
    """Apply one physical row mutation with the same linked SQLite engine."""
    image.sqlite3_open.argtypes = [c.c_char_p, c.POINTER(c.c_void_p)]
    image.sqlite3_exec.argtypes = [c.c_void_p, c.c_char_p, c.c_void_p, c.c_void_p, c.c_void_p]
    image.sqlite3_changes.argtypes = image.sqlite3_close.argtypes = [c.c_void_p]
    db = c.c_void_p()
    # Setup failure cannot stand in for rejection of damaged evidence.
    if image.sqlite3_open(path, c.byref(db)):
        raise ValueError("cannot open test database")
    # Require exactly one damaged row.
    try:
        # Keep deletion tests independent of the manifest codec.
        if image.sqlite3_exec(db, sql.encode(), None, None, None) or image.sqlite3_changes(db) != 1:
            raise ValueError(sql)
    # Release the session before reopening through the public adapter.
    finally:
        # Require a clean close even after an unsuccessful mutation.
        if image.sqlite3_close(db):
            raise ValueError("cannot close test database")


def exercise(image, path):
    """Compare every delivery revision and the full surviving wire sequence."""
    run = image.rx_ballots
    run.argtypes = [c.c_char_p, *([c.c_uint64] * 5), c.c_bool, c.POINTER(View)]
    run.restype = c.c_uint64
    keys = ed25519(6, b"")[0]
    genesis = blake2b(bytes(297), digest_size=32).digest()

    def signed(phase, voter, root, number=9):
        """Keep the same signed header and vary the posterior root."""
        body = message(genesis, 17, number, phase, voter, bytes(297), bytes([root]) * 32)
        return body + ed25519(1, body, first=voter)[1]

    def read(votes=(), commits=(), *, number=9, stale=False, cap=None, public=keys):
        """Read with exact byte capacity unless explicitly shortened."""
        wires = (*votes, *commits)
        size = sum(map(len, wires)) if cap is None else cap
        return run(path, len(path) + 1, number, len(votes), len(commits), size, stale,
                   views(public, genesis, *wires))

    def put(wire, stale=False):
        """Open, deliver and close without sharing a handle with the next call."""
        return run(path, len(path) + 1, 0, 0, 0, 0, stale, views(keys, genesis, wire))

    def expect(actual, expected):
        """Keep checks active under optimized Python."""
        # Wrong lengths and byte mismatches have a separate failure sentinel.
        if actual != expected:
            raise ValueError(f"expected revision {expected}, got {actual}")

    start = read()
    # A missing initial snapshot would make the rejection cases vacuous.
    if not start or start == 2**64 - 1:
        raise ValueError("cannot read empty round")
    a, b, extra = (signed(1, 0, root) for root in range(3))
    c1, c2 = signed(2, 5, 0), signed(2, 5, 1)
    early, late = signed(1, 3, 0, 8), signed(1, 4, 0, 10)
    expect(put(signed(0, 0, 0)), 0)
    expect(put(a, True), 0)
    # Retain the first two targets and ignore verified excess deliveries.
    for wire, offset in ((late, 0), (c1, 1), (a, 2), (a, 3), (b, 3), (extra, 4),
                         (c2, 4), (early, 5), (b, 6)):
        expect(put(wire), start + offset)
    bad = extra[:-1] + bytes([extra[-1] ^ 1])
    expect(put(bad), 0)
    votes, commits = (a, b), (c1, c2)
    expect(read(votes, commits), start + 6)
    expect(read((early,), number=8), start + 6)
    expect(read((late,), number=10), start + 6)
    expect(read(votes, commits, stale=True), 0)
    expect(read(votes, commits, cap=4 * len(a) - 1), 0)
    expect(read(votes, commits, public=keys[:32] + keys[64:96] + keys[32:64] + keys[96:]), 0)

    file = Path(path.decode())
    clean = file.read_bytes()
    prefix = (b"L" + (17).to_bytes(8, "little") + (9).to_bytes(8, "little")).hex()
    second = f"{prefix}000001"
    # Test missing rows, missing counts, bad signatures and duplicate targets.
    for sql in (f"DELETE FROM rx WHERE k=x'{second}'",
                f"DELETE FROM rx WHERE k=x'{prefix}'",
                f"UPDATE rx SET v=x'{bad.hex()}' WHERE k=x'{second}'",
                f"UPDATE rx SET v=x'{a.hex()}' WHERE k=x'{second}'",
                f"UPDATE rx SET v=x'{c1.hex()}' WHERE k=x'{second}'"):
        damage(image, path, sql)
        expect(read(votes, commits), 0)
        file.write_bytes(clean)
        expect(read(votes, commits), start + 6)
