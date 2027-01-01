# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read completed historical votes from private SQLite fixtures without a signing callback."""

from contextlib import closing
import ctypes as c
from pathlib import Path
import sqlite3
import tempfile

from retained import HERE, ROOT, Voter, bind, build_library, require
from live import digest


def rows(path):
    """Snapshot every row between native owner lifetimes."""
    with closing(sqlite3.connect(path)) as db:
        return dict(db.execute("select k,v from rx"))


def check(image, path, expected=None, voter=0, target=3, election=0):
    """Require immutable storage and untouched output on any refused read."""
    before = rows(path)
    owner = Voter(image, path, False)
    output = c.create_string_buffer(bytes([17]) * 64, 64)
    # Always relinquish exclusive ownership before comparing the archive.
    try:
        ok = image.rx_response(owner.obj, voter, target, election, output)
        require(ok == (expected is not None), "response status")
        require(output.raw == (expected or bytes([17]) * 64), "response bytes")
    # Release the native connection even on a failed assertion.
    finally:
        owner.close()
    require(before == rows(path), "historical read changed storage")


def controls(image, out):
    """Check absent, pending, completed and damaged reservations independently."""
    path = out / "empty"
    Voter(image, path).close()
    check(image, path)
    path = out / "pending"
    owner = Voter(image, path)
    owner.begin(0)
    owner.close()
    check(image, path)
    path = out / "complete"
    owner = Voter(image, path)
    owner.begin(0)
    owner.record()
    owner.release()
    owner.close()
    check(image, path, owner.wire[-64:])
    check(image, path, voter=1)
    check(image, path, target=2)
    check(image, path, election=1)
    key, = [k for k in rows(path) if k.startswith(b"G")]
    raw = rows(path)[key]
    damaged = raw[:-33] + bytes([raw[-33] ^ 1])
    # Even a resealed row must verify under the original signer.
    for value in (raw[:-1], damaged + digest(damaged)):
        with closing(sqlite3.connect(path)) as db:
            db.execute("update rx set v=? where k=?", (value, key))
            db.commit()
        check(image, path)


def main():
    """Use the same native SQLite and finality setup at both optimization levels."""
    # Keep all generated databases and shared libraries inside the assigned checkout.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
            out = Path(temp)
            image = build_library(out, HERE / "response.xlls", ["-I", "rx-live=verification/finality"],
                                  level=level, libraries=(ROOT / "build/storage/sqlite3.o",))
            bind(image)
            image.rx_response.argtypes = [c.c_void_p, c.c_uint64, c.c_uint64, c.c_uint64, c.c_void_p]
            image.rx_response.restype = c.c_uint8
            controls(image, out)
            print(level, "read-only response checks passed", flush=True)


# Imports must never open the fixture database.
if __name__ == "__main__":
    main()
