# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the native storage checks without linking a system SQLite."""

import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/trie"))
from verify import build_library
import race
import ballots
import legacy
import commit


def native(out, source, level):
    """Reuse the normal xllc and Clang flags with the pinned object."""
    modules = ("finality", "storage", "chain", "types", "codecs", "assurance", "audit", "stf",
               "work", "erasure", "merkle", "pvm", "guarantee", "lib/crypto")
    imports = [arg for path in modules for arg in ("-I", f"rx-{Path(path).name}={path}")]
    imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
    imports.extend(["-I", "rx-storage-tests=verification/storage"])
    imports.extend(["-I", "rx-assurance-tests=tests/assurance"])
    return build_library(out, HERE / source, imports, level=level,
                         libraries=(ROOT / "build/storage/sqlite3.o",))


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


def progress_partial(image, out):
    """Retry every start transition with exactly one surviving control row."""
    seed = image.rx_progress_seed
    seed.argtypes = [c.c_char_p, c.c_uint64]
    seed.restype = c.c_bool
    retry = image.rx_progress_retry
    retry.argtypes = [c.c_char_p, c.c_uint64, c.c_uint64, c.c_uint64]
    retry.restype = c.c_int64
    # Delete one of the two records from an otherwise valid initialization.
    for key in (b"RXGF", b"F"):
        file = out / (key.decode() + ".sqlite")
        path = bytes(file)
        # Establish the trusted genesis and selector before damaging one row.
        if not seed(path, len(path) + 1):
            raise ValueError("cannot initialize journal")
        ballots.damage(image, path, f"DELETE FROM rx WHERE k=x'{key.hex()}'")
        damaged = file.read_bytes()
        # The latter two requests would be valid selector transitions in isolation.
        for election, number in ((0, 1), (0, 2), (1, 1)):
            status = retry(path, len(path) + 1, election, number)
            # Preserve the catalog, immutable row and surviving control bytes.
            if status != 0 or file.read_bytes() != damaged:
                raise ValueError(f"reinitialized without {key} at {election}/{number}")


def progress_damage(image, path):
    """Distinguish a missing selector or corrupt tip from catalog failure."""
    read = image.rx_progress_read
    read.argtypes = [c.c_char_p, c.c_uint64]
    read.restype = c.c_int64
    file = Path(path.decode())
    clean = file.read_bytes()
    # Target the mutable selector, pointer and latest immutable decision.
    for sql in ("DELETE FROM rx WHERE k=x'46'",
                "DELETE FROM rx WHERE k=x'52584746'",
                "UPDATE rx SET v=zeroblob(length(v)) WHERE k=x'52584746'",
                "UPDATE rx SET v=zeroblob(length(v)) WHERE k="
                "(SELECT CAST(x'5258474a'||substr(v,5,8) AS BLOB) FROM rx WHERE k=x'52584746')"):
        ballots.damage(image, path, sql)
        # Reopening must succeed and the journal must fail.
        if read(path, len(path) + 1) != 0:
            raise ValueError(f"journal corruption accepted after {sql}")
        file.write_bytes(clean)
        # Restore the positive control for every independent case.
        if read(path, len(path) + 1) != 1:
            raise ValueError("intact journal refused")


def exercise(source, symbol):
    """Run one native fixture with a fresh database for each level."""
    # Keep the two optimization levels independent.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build/storage") as directory:
            out = Path(directory)
            image = native(out, source, level)
            # Only the transaction fixture exports the schema refusal probe.
            if symbol == "rx_transactions":
                incompatible(image, out, level)
                seek_archive(image, out)
            run = getattr(image, symbol)
            run.argtypes = [c.c_char_p, c.c_uint64]
            run.restype = c.c_bool
            path = bytes(out / "test.sqlite")
            # Include the single terminating byte supplied by ctypes.
            if not run(path, len(path) + 1):
                raise ValueError(f"{level} failed {source}")
            # Check journal consistency independently of catalog integrity.
            if symbol == "rx_progress":
                progress_partial(image, out)
                progress_damage(image, path)
            # Reuse the eligible fork left by the history fixture.
            if symbol == "rx_history":
                race.compete(image, path)
                # Reopen the same fork with a separate finality bridge.
                bridge = out / "ballots"
                bridge.mkdir()
                ballots.exercise(native(bridge, "ballots.xlls", level), path)
                print(level, "signed ballots passed")
            print(level, source, "passed")


def custody():
    """Give each geometry a separate database and the same verified column fixture."""
    # Repeat proof verification on both optimized and unoptimized builds.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build/storage") as directory:
            out = Path(directory)
            image = native(out, "custody.xlls", level)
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
                    raise ValueError(f"{level} failed {profile} custody")
                prior = out / (profile + "-legacy.sqlite")
                legacy.restore(prior, profile)
                # Reopen old duties alongside a newly verified rotated column.
                if not reopen(bytes(prior), len(bytes(prior)) + 1, profile == "full"):
                    raise ValueError(f"{level} failed {profile} legacy custody")
                print(level, profile, "custody and RXC1 restart passed")


def main():
    """Exercise native contention, rollback, binary values and reopen."""
    exercise("transactions.xlls", "rx_transactions")
    # Use a fresh pinned library for every commit fault matrix.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build/storage") as directory:
            out = Path(directory)
            commit.exercise(native(out, "commit.xlls", level), out)
    exercise("history.xlls", "rx_history")
    exercise("progress.xlls", "rx_progress")
    custody()


# Other storage fixtures reuse the same pinned build.
if __name__ == "__main__":
    main()
