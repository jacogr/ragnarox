# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline unsigned Tiny creation and clean restart with a controller-held exact tip."""

import ctypes as c
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import struct
import sys
import tempfile

from public import ROOT, anchor

sys.path.insert(0, str(ROOT / "verification/storage"))
from resident import build_library, digest, encode, le, require

INPUT, STORAGE, NODE, CLOSE, OK = range(5)
GEOMETRY = struct.pack("<IIIQQQQI", 2, 12, 3, 50000000, 1000000000, 10000000, 20000000, 32)
GENESIS = bytes.fromhex("a3911afe863a4743796d1c1cb162b49d3bc56a2c88bcab0304320588b84bedea")


def seal(data):
    """Append the local checksum."""
    return data + digest(data)


def history(identity, batches):
    """Predict the exact physical chain without reading any candidate files."""
    head = seal(b"RXT1" + identity + bytes(48) + digest(b""))
    log = b""
    # The genesis import and RXN1 binding commit separately.
    for number, rows in enumerate(batches, 1):
        payload = encode(rows)
        end = len(log) + 213 + len(payload)
        head = seal(b"RXT1" + identity + le(number) + le(end) + head[-32:] + digest(payload))
        log += head + payload
    return head, log


def expected(config, genesis=GENESIS):
    """Construct all six logical rows from the independent public genesis."""
    record = config[5:]
    root = record[44:76]
    header = bytes(32) + root + bytes(233)
    require(digest(header) == record[12:44] == genesis, "genesis")
    index = b"I" + le(0)
    catalog = b"RXM1" + GEOMETRY + le(1) + le(1) + le(0) + genesis * 3 + b"\x01"
    rows = [(b"T", seal(le(0)), False), (b"B" + genesis, record, False),
            (b"H" + genesis, seal(root + record[-32:] + header), False),
            (index, seal(index + genesis), False), (b"M", seal(catalog), True)]
    return rows, [(b"RXN1", digest(config), False)]


def contents(root):
    """Preserve every directory entry and file byte across refusal."""
    return {p.relative_to(root): None if p.is_dir() else p.read_bytes() for p in root.rglob("*")}


def check(run, root):
    """Keep the saved head outside the directory and track the exact rejection stage."""
    config = b"RXN1\0" + anchor()
    identity = os.urandom(32) + GENESIS + sha256(GEOMETRY).digest() + b"\0"
    initial, _ = history(identity, [])
    rows, binding = expected(config)
    prior, prefix = history(identity, [rows])
    ready, log = history(identity, [rows, binding])
    db = root / "db"

    def attempt(status, tip=ready, *, create=False, raw=identity, cfg=config, fault=False):
        """Refusals cannot release a head or silently modify the archive."""
        require(len(raw) == 97 and len(tip) == 213, "ABI")
        before = contents(root)
        sentinel = b"\xa5" * 213
        out = c.create_string_buffer(sentinel, 213)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            actual = run(fd, create, cfg, len(cfg), raw, tip, fault, out)
        finally:
            os.close(fd)
        require(actual == status, (status, actual, create, fault))
        require(out.raw == (ready if status == OK else sentinel), "handoff")
        # Only the single successful explicit initialization may write.
        if not (create and status == OK):
            require(contents(root) == before, "unexpected mutation")
        return out.raw

    attempt(STORAGE)
    attempt(INPUT, initial, create=True, cfg=config[:-1])
    # Reject both light mode and a byte that would truncate to full mode.
    for offset, mask in ((32, 1), (64, 1), (96, 1), (96, 2)):
        bad = bytearray(identity)
        bad[offset] ^= mask
        zero, _ = history(bytes(bad), [])
        attempt(INPUT, zero, create=True, raw=bytes(bad))
    # Legacy and ambiguous directories must stay untouched even on explicit init.
    for name in ("node.sqlite", "node.sqlite-wal", "extra"):
        member = root / name
        member.write_bytes(b"keep")
        attempt(STORAGE, initial, create=True)
        member.unlink()
    saved = attempt(OK, initial, create=True)
    require((db / "log").read_bytes() == log and (db / "tip").read_bytes() == ready, "exact archive")
    attempt(STORAGE, initial, create=True)
    # Reopen twice with the last acknowledged copy, never the candidate tip.
    for _ in range(2):
        saved = attempt(OK, saved)
    attempt(CLOSE, saved, fault=True)
    attempt(OK, saved)
    attempt(STORAGE, prior)
    attempt(STORAGE, raw=bytes([identity[0] ^ 1]) + identity[1:])
    attempt(NODE, cfg=b"RXN1\x01" + config[5:])
    outer = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(outer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        attempt(STORAGE)
    finally:
        os.close(outer)
    with (db / "lock").open("rb") as gate:
        fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        attempt(STORAGE)
    # A mixed layout or pending publication must not trigger cleanup.
    for member in (root / "node.sqlite-shm", db / "pending"):
        member.touch()
        attempt(STORAGE)
        member.unlink()
    (db / "log").write_bytes(log + b"x")
    attempt(STORAGE)
    (db / "log").write_bytes(prefix)
    (db / "tip").write_bytes(prior)
    attempt(STORAGE, saved)
    attempt(NODE, prior)
    # A same-generation fork can pass physical checks only with its own exact tip.
    other = b"RXN1\x01" + config[5:]
    fork, data = history(identity, [rows, [(b"RXN1", digest(other), False)]])
    (db / "log").write_bytes(data)
    (db / "tip").write_bytes(fork)
    attempt(STORAGE, saved)
    attempt(NODE, fork)
    # Rebuild each transaction chain so storage must admit the logical error first.
    catalog = rows[-1][1][:-32]
    for index, value in ((0, seal(le(1))), (1, b"bad record"), (2, b"bad link"),
                         (3, seal(b"I" + le(0) + bytes(32))), (4, seal(catalog[:-1] + b"\0")),
                         (4, seal(catalog[:60] + le(2) + catalog[68:])),
                         (4, seal(catalog[:108] + bytes(32) + catalog[140:])),
                         (4, seal(catalog[:140] + bytes(32) + catalog[172:]))):
        changed = rows.copy()
        key, _, replace = changed[index]
        changed[index] = (key, value, replace)
        tip, data = history(identity, [changed, binding])
        (db / "log").write_bytes(data)
        (db / "tip").write_bytes(tip)
        attempt(NODE, tip)


def main():
    """Run only isolated correctness checks at the acceptance optimization level."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        out = Path(directory)
        lib = build_library(out, Path(__file__).with_suffix(".xlls"), [], level="-O3")
        run = lib.rx_native_start
        ptr = c.c_void_p
        run.argtypes = [c.c_int, c.c_bool, ptr, c.c_uint64, ptr, ptr, c.c_bool, ptr]
        run.restype = c.c_int64
        root = out / "owner"
        root.mkdir(mode=0o700)
        check(run, root)
        print("-O3 native Tiny clean restart passed")


# Importing the fixture never opens a store.
if __name__ == "__main__":
    main()
