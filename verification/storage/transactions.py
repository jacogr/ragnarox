# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the native storage checks without linking a system SQLite."""

import ctypes as c
from pathlib import Path

from fixture_runner import invoke, native, workspace
import race
import native_progress
import ballots
import legacy
import commit
import native_transactions

# Keep every suite on the same optimized build in local and master runs.
LEVEL = "-O3"


def seed_archive(image, path, sql):
    """Create an independent fixture with the same pinned SQLite library."""
    image.sqlite3_open.argtypes = [c.c_char_p, c.POINTER(c.c_void_p)]
    image.sqlite3_exec.argtypes = [c.c_void_p, c.c_char_p, c.c_void_p, c.c_void_p, c.c_void_p]
    image.sqlite3_close.argtypes = [c.c_void_p]
    db = c.c_void_p()
    # SQLite can return a live handle even when opening the file fails.
    try:
        # Do not mistake a setup failure for an expected refusal.
        if image.sqlite3_open(path, c.byref(db)):
            raise ValueError(f"cannot open fixture {path}")
        # A failed insert must not pass as an empty range.
        if image.sqlite3_exec(db, sql.encode(), None, None, None):
            raise ValueError(f"cannot populate fixture {path}")
    # Always release the independent connection.
    finally:
        # Close before testing the adapter and comparing file contents.
        if db and image.sqlite3_close(db):
            raise ValueError(f"cannot close fixture {path}")


def incompatible(image, out, level):
    """Use the linked SQLite object to create and inspect incompatible files."""
    refuse = image.rx_refuse
    refuse.argtypes = [c.c_char_p, c.c_uint64]
    refuse.restype = c.c_bool
    cases = (
        "CREATE TABLE rx(k BLOB,v BLOB NOT NULL)",
        "CREATE TABLE unrelated(k BLOB,v BLOB NOT NULL)",
        "CREATE TABLE rx(k BLOB PRIMARY KEY ON CONFLICT REPLACE,v BLOB NOT NULL) WITHOUT ROWID",
        "CREATE TABLE rx(k BLOB PRIMARY KEY ON CONFLICT REPLACE,v BLOB NOT NULL) WITHOUT ROWID, STRICT",
        "CREATE TABLE rx(k BLOB,v BLOB,PRIMARY KEY(k,v)) WITHOUT ROWID",
        "CREATE TABLE rx(k TEXT PRIMARY KEY,v BLOB NOT NULL) WITHOUT ROWID",
        "CREATE TABLE rx(k BLOB PRIMARY KEY,v BLOB NOT NULL) WITHOUT ROWID",
        "CREATE TABLE rx(k BLOB PRIMARY KEY,v BLOB NOT NULL) WITHOUT ROWID, STRICT;"
        "CREATE TRIGGER clear AFTER UPDATE ON rx BEGIN DELETE FROM rx; END",
    )
    # A primary key on both columns still permits conflicting values per signer.
    for index, schema in enumerate(cases):
        file = out / f"incompatible-{index}.sqlite"
        path = bytes(file)
        # Populate the unrelated table too, so provisional creation must roll back.
        table = "unrelated" if "unrelated" in schema else "rx"
        seed_archive(image, path, schema + f"; INSERT INTO {table} VALUES(x'61',x'62')")
        before = file.read_bytes()
        # A failed open must preserve both the schema and the original rows.
        if not refuse(path, len(path) + 1) or file.read_bytes() != before:
            raise ValueError(f"{level} accepted or changed fixture {index}")


def seek_archive(image, out):
    """Populate the original strict schema without calling the storage adapter."""
    file = out / "seek.sqlite"
    path = bytes(file)
    seed_archive(image, path,
                 "CREATE TABLE rx(k BLOB PRIMARY KEY,v BLOB NOT NULL) WITHOUT ROWID, STRICT;"
                 "INSERT INTO rx VALUES (x'ff',x'01'),(x'4c00ff',x'02'),(x'4d',x'03'),"
                 "(x'4c00',x'04'),(x'',x'05')")
    before = file.read_bytes()
    seek = image.rx_seek
    seek.argtypes = [c.c_char_p, c.c_uint64]
    seek.restype = c.c_bool
    # Neither a successful read nor a failed read may modify existing storage.
    if not seek(path, len(path) + 1) or file.read_bytes() != before:
        raise ValueError("seek failed or changed the existing archive")


def exercise(source, symbol):
    """Run one optimized fixture with its own database."""
    with workspace() as directory:
        out = Path(directory)
        image = native(out, source, LEVEL)
        # Only the transaction fixture exports the schema refusal probe.
        if symbol == "rx_transactions":
            incompatible(image, out, LEVEL)
            seek_archive(image, out)
        path = invoke(image, source, symbol, out, LEVEL)
        # Reuse the eligible fork left by the history fixture.
        if symbol == "rx_history":
            race.compete(image, path)
            # Reopen the same fork with a separate finality bridge.
            bridge = out / "ballots"
            bridge.mkdir()
            ballots.exercise(native(bridge, "ballots.xlls", LEVEL), path)
            print(LEVEL, "signed ballots passed")
        print(LEVEL, source, "passed")


def custody():
    """Give each geometry a separate database and the same verified column fixture."""
    with workspace() as directory:
        out = Path(directory)
        image = native(out, "custody.xlls", LEVEL)
        run = image.rx_custody
        run.argtypes = [c.c_char_p, c.c_uint64, c.c_bool]
        run.restype = c.c_bool
        reopen = image.rx_legacy
        reopen.argtypes = run.argtypes
        reopen.restype = c.c_bool
        # Include two exports and the proof page under both schedules.
        for profile in ("tiny", "full"):
            path = bytes(out / (profile + ".sqlite"))
            # A failed restore or a successful expired lookup fails the test.
            if not run(path, len(path) + 1, profile == "full"):
                raise ValueError(f"{LEVEL} failed {profile} custody")
            prior = out / (profile + "-legacy.sqlite")
            legacy.restore(prior, profile)
            # Reopen old duties alongside a newly verified rotated column.
            if not reopen(bytes(prior), len(bytes(prior)) + 1, profile == "full"):
                raise ValueError(f"{LEVEL} failed {profile} legacy custody")
            print(LEVEL, profile, "custody and RXC1 restart passed")


def main():
    """Exercise native contention, rollback, binary values and reopen."""
    native_transactions.exercise(LEVEL)
    exercise("transactions.xlls", "rx_transactions")
    # Keep the older commit controls isolated until native parity is reviewed.
    with workspace() as directory:
        out = Path(directory)
        commit.exercise(native(out, "commit.xlls", LEVEL), out)
    exercise("history.xlls", "rx_history")
    native_progress.exercise(LEVEL)
    custody()


# Other storage fixtures reuse the same pinned build.
if __name__ == "__main__":
    main()
