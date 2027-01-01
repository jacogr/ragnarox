# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay independently signed Tiny blocks across a change of active order."""

from contextlib import closing
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

from epoch import ROOT, digest, key, require, sequence

sys.path.insert(0, str(ROOT / "verification/finality"))
from vote import ed25519, message


def catchup(frames):
    """Sign both phases of outgoing round two from genesis through slot 24."""
    genesis = digest(frames[0][1])
    _, header, root, _ = frames[24]
    target = digest(header) + root
    packet = b"RXGC1" + genesis + struct.pack("<QQ", 0, 2) + genesis + frames[0][2] + target
    # Both quorums use the original electorate, before applying the handoff.
    for phase in (1, 2):
        packet += struct.pack("<H", 5)
        # Each signature binds the full header and the independently replayed root.
        for voter in range(5):
            raw = message(genesis, 0, 2, phase, voter, header, root)
            packet += struct.pack("<H", voter) + target + ed25519(1, raw, first=voter)[1]
    return packet


def rows(path):
    """Compare every application row after the native writer exits."""
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return dict(db.execute("select k,v from rx"))


def probe(binary, archive, pin, *items, init=False, reject=False):
    """Feed only signed inputs and the immutable genesis to a new native owner."""
    payload = struct.pack("<I", init)
    # No expected commitment or transition outcome is passed to the owner.
    for item in (pin, *items):
        payload += struct.pack("<I", len(item)) + item
    result = subprocess.run([binary, archive], input=payload, stdout=subprocess.PIPE, timeout=60)
    require(result.returncode == int(reject), (archive, result.returncode, reject))
    return result.stdout


def expected(frames, child):
    """Read each audit roster from the actual parent in independent STF history."""
    keys = bytearray()
    # Slot 24 still uses slot 12 for duties. Slot 25 uses the reordered slot 24.
    for slot in ((0, 11, 12, 24) if child else (0, 11, 12)):
        roster = frames[slot][3][key(8)]
        require(len(roster) == 2017 and roster[0] == 6, "unexpected active roster")
        keys.extend(roster[1:])
    return bytes(keys) + frames[25 if child else 24][2]


def prefix(binary, archive, pin, frames):
    """Establish and reopen set one, round one before providing any child."""
    blocks = [frames[slot][0] for slot in (11, 12, 24)]
    output = probe(binary, archive, pin, *blocks, catchup(frames), init=True)
    require(output == expected(frames, False), "wrong audit duties before restart")
    before = rows(archive)
    child = digest(frames[25][1])
    require(b"B" + child not in before and b"H" + child not in before, "stored child")
    require(all(frames[25][0] not in v and frames[25][2] not in v for v in before.values()),
            "unexpected child wire or posterior")
    require(probe(binary, archive, pin) == output and rows(archive) == before, "prefix recovery")
    return before


def exercise(binary, path, level):
    """Check a moved validator, altered seal and body, and repeated signed replay."""
    record, _, frames = sequence(path, level)
    pin = b"RXN1" + bytes([1]) + record
    archive = path / "owner.sqlite"
    before = prefix(binary, archive, pin, frames)
    wire = frames[25][0]
    # Damage the last seal byte or the body while keeping the parent intact.
    for at in (len(frames[25][1]) - 1, len(wire) - 1):
        bad = wire[:at] + bytes([wire[at] ^ 1]) + wire[at + 1:]
        probe(binary, archive, pin, bad, reject=True)
        require(rows(archive) == before, "rejected block changed archive")
    output = probe(binary, archive, pin, wire)
    require(output == expected(frames, True), "wrong child duties or posterior")
    after = rows(archive)
    # Exercise retained roster lifetimes after the parent scratch has been reused.
    for _ in range(2):
        require(probe(binary, archive, pin) == output and rows(archive) == after, "child recovery")
    print(level, "signed 24 to 25 replay and retained audit rosters passed")


def main():
    """Use a separate native executable and fresh storage at each optimization level."""
    # Never share an archive between native builds.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            exercise(ROOT / "build" / ("boundary" + level), Path(directory), level)


# Importing the fixture helpers must never start a native run.
if __name__ == "__main__":
    main()
