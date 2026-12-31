# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise authenticated missing-target hints across a signed Tiny handoff."""

from contextlib import closing
import ctypes as c
from pathlib import Path
import sqlite3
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
            exercise(image, out / "deferred")
            print(level, "deferred ballot handoff passed", flush=True)


# Imports leave local storage untouched.
if __name__ == "__main__":
    main()
