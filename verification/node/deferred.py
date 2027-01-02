# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise authenticated missing-target hints across a signed Tiny handoff."""

from contextlib import closing
import ctypes as c
from pathlib import Path
import sqlite3
import struct
import tempfile

from retained import HERE, ROOT, Voter, bind, build_library, packet, require, signed

REJECT, WAIT, FETCH, ADMIT = range(4)


def exercise(image, path):
    """Use one independent cache and one SQLite writer for this network session."""
    v = Voter(image, path)
    cache = (c.c_uint64 * ((image.rx_cache_size() + 7) // 8))()

    def poll(token, body, now, action, *, peer=1, walking=False, missing=True):
        """Check the decision and the fixture's exact fetch hash assertion."""
        actual = image.rx_poll(v.obj, cache, peer, token, body, len(body), now, walking, missing)
        require(actual == action, f"token {token} at {now} returned {actual}, expected {action}")

    old = signed(1, target=4)
    same = signed(0, target=4)
    new = signed(2, target=4, election=1)
    poll(0, old, 0, REJECT)
    poll(1, old, 0, REJECT, peer=6)
    poll(1, old, 0, WAIT, walking=True)
    poll(1, old, 1, FETCH)
    poll(2, same, 2, FETCH, peer=0)
    poll(3, new, 3, REJECT, peer=2)
    proof = packet(2, True, head=3)
    v.apply(5, proof)
    v.apply(3, proof)
    v.status(3, 1, 1)
    # Position one moved to two. Position zero retained the identical signing key.
    poll(1, old, 501, REJECT)
    poll(2, same, 502, REJECT, peer=0)
    poll(4, new[:-1] + bytes([new[-1] ^ 1]), 503, REJECT)
    # An advisory proposal must leave both a fresh and an occupied lane unchanged.
    proposal = signed(0, phase=0, target=4, election=1)

    def snapshot():
        """Compare every peer lane and durable row before and after the proposal."""
        with closing(sqlite3.connect(path)) as db:
            return bytes(cache), dict(db.execute("select k,v from rx"))

    # The second pair of proposals arrives while token five still owns a retry window.
    for token in (51, 53):
        before = snapshot()
        poll(token, proposal, 601, REJECT)
        poll(token + 1, proposal, 602, REJECT, missing=False)
        v.send(proposal, False)
        require(snapshot() == before, "primary proposal mutated ballot state")
        # Populate the lane only after testing the empty case.
        if token == 51:
            poll(5, new, 600, FETCH)
    poll(5, new, 599, WAIT)
    poll(5, new, 1099, WAIT)
    poll(5, new, 1100, WAIT, walking=True)
    poll(5, new, 1100, FETCH)
    poll(5, new, 1599, WAIT)
    poll(5, new, 1600, FETCH)
    poll(5, new, 2099, WAIT)
    poll(5, new, 2100, WAIT, walking=True)
    poll(5, new, 2100, REJECT)
    poll(6, new, 2101, FETCH)
    poll(7, old, 2102, REJECT)
    poll(8, new, 2103, FETCH)
    poll(8, new, 2104, ADMIT, missing=False, walking=True)
    # A known header still requires ordinary scope checks after lookup.
    wrong = signed(2, target=1, election=1)
    poll(9, wrong, 2105, ADMIT, missing=False)
    v.send(wrong, False)
    v.send(new)
    poll(10, new, 2106, ADMIT, missing=False)
    v.send(new)
    v = v.reopen()
    v.status(3, 1, 1)
    v.send(old, False)
    v.send(new)
    v.close()
    with closing(sqlite3.connect(path)) as db:
        # Select only signed ballot rows for the complete little-endian set ID.
        rows = [value for key, value in db.execute("select k,v from rx")
                if len(key) == 20 and key.startswith(b"L") and key[1:9] == (1).to_bytes(8, "little")]
    require(rows == [new], "expected exactly one original ballot after reopen")


def three_peers(image, path):
    """Interleave three authenticated hints for the same hidden structural block."""
    v = Voter(image, path)
    proof = packet(2, True, head=3)
    v.apply(5, proof)
    v.apply(3, proof)
    v.status(3, 1, 1)
    cache = (c.c_uint64 * ((image.rx_cache_size() + 7) // 8))()
    # Peer identities stay fixed across the handoff. Original signer one now votes at two.
    positions = {1: 2, 3: 3, 5: 5}
    bodies = {peer: signed(slot, target=4, election=1) for peer, slot in positions.items()}
    empty = (0, 0, 0)
    lanes = [empty] * 6

    def rows():
        """Capture committed bytes between polls and across shutdown."""
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            return dict(db.execute("select k,v from rx"))

    def poll(peer, token, now, action, attempts=0, last=0, *, walking=False, missing=True):
        """Check the selected token and every untouched lane after this decision."""
        body = bodies[peer]
        actual = image.rx_poll(v.obj, cache, peer, token, body, len(body), now, walking, missing)
        context = f"peer {peer} token {token} at {now}"
        require(actual == action, f"{context} action {actual}, expected {action}")
        lanes[peer] = empty if action in (REJECT, ADMIT) else (token, attempts, last)
        # One peer's replacement, exhaustion or admission cannot clear another peer's hint.
        for index, expected in enumerate(lanes):
            require(image.rx_hint_matches(v.obj, cache, index, *expected), f"{context} lane {index}")

    baseline = rows()
    poll(1, 1, 1000, FETCH, 1, 1000)
    poll(3, 2, 1001, WAIT, walking=True)
    poll(5, 3, 1002, WAIT, walking=True)
    poll(3, 2, 1100, FETCH, 1, 1100)
    poll(1, 1, 1499, WAIT, 1, 1000)
    poll(1, 1, 1500, FETCH, 2, 1500)
    poll(3, 2, 1599, WAIT, 1, 1100)
    poll(3, 2, 1600, FETCH, 2, 1600)
    # A new token starts its own budget even inside the previous retry interval.
    poll(3, 4, 1601, FETCH, 1, 1601)
    poll(1, 1, 2000, FETCH, 3, 2000)
    poll(3, 4, 2101, FETCH, 2, 2101)
    poll(1, 1, 2499, WAIT, 3, 2000)
    poll(1, 1, 2500, WAIT, 3, 2000, walking=True)
    poll(1, 1, 2500, REJECT)
    poll(5, 3, 2501, FETCH, 1, 2501)
    poll(1, 5, 2502, FETCH, 1, 2502)
    require(rows() == baseline, "missing-target hints changed durable state")

    expected = {}
    committed = baseline
    # Expose the existing block to lookup while all three retry windows are still open.
    for peer, token in ((3, 4), (5, 3), (1, 5)):
        poll(peer, token, 2503, ADMIT, walking=True, missing=False)
        require(rows() == committed, f"peer {peer} hint bypassed normal admission")
        v.send(bodies[peer])
        expected[b"L" + struct.pack("<QQHB", 1, 1, positions[peer], 0)] = bodies[peer]
        committed = rows()
        ballots = {k: row for k, row in committed.items() if len(k) == 20 and k.startswith(b"L")
                   and k[1:9] == struct.pack("<Q", 1)}
        require(ballots == expected, f"peer {peer} admitted voters")
        v.send(bodies[peer])
        require(rows() == committed, f"peer {peer} duplicate changed storage")
    v = v.reopen()
    v.status(3, 1, 1)
    v.close()
    require(rows() == committed, "three-peer recovery changed storage")


def main():
    """Build the isolated bridge at both optimization levels."""
    # Keep the structural stores independent.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = build_library(out, HERE / "deferred.xlls", ["-I", "rx-live=verification/finality"],
                                  level=level, libraries=(ROOT / "build/storage/sqlite3.o",))
            bind(image)
            ptr, size = c.c_void_p, c.c_uint64
            image.rx_cache_size.restype = size
            image.rx_poll.argtypes = [ptr, ptr, size, size, c.c_char_p, size, size, c.c_bool, c.c_bool]
            image.rx_poll.restype = c.c_int64
            image.rx_hint_matches.argtypes = [ptr, ptr, size, size, size, size]
            image.rx_hint_matches.restype = c.c_bool
            exercise(image, out / "deferred")
            three_peers(image, out / "three-peers")
            print(level, "deferred ballot handoff passed", flush=True)


# Imports leave local storage untouched.
if __name__ == "__main__":
    main()
