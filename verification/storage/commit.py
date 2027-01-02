# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise COMMIT under reader contention using two pinned connections."""

import ctypes as c
from contextlib import closing
import sqlite3
import time

Hook = c.CFUNCTYPE(c.c_int, c.c_void_p)
Authorize = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_int, *([c.c_char_p] * 4))
Trace = c.CFUNCTYPE(c.c_int, c.c_uint, c.c_void_p, c.c_void_p, c.c_char_p)


def require(ok, detail):
    """Keep checks enabled under optimized Python."""
    # Include the observed result on failure.
    if not ok:
        raise ValueError(detail)


def case(lib, file, mode):
    """Count statement executions and check the only durable outcome."""
    path = bytes(file)
    store = c.create_string_buffer(lib.rx_store_size())
    db = lib.rx_begin(path, len(path) + 1, store)
    require(db, "writer setup")
    reader = c.c_void_p()
    sql = []
    releases = []

    @Trace
    def record(kind, user, stmt, text):
        """Release the reader on a known attempt without thread timing."""
        sql.append(text)
        # Report callback failures outside ctypes.
        if mode == "release" and text == b"COMMIT" and sql.count(text) == 3:
            releases.append(lib.sqlite3_exec(reader, b"ROLLBACK", None, None, None))
        return 0

    @Authorize
    def authorize(user, action, first, *args):
        """Deny only the writer's explicit rollback in one case."""
        return int(mode == "deny" and action == sqlite3.SQLITE_TRANSACTION
                   and first == b"ROLLBACK")

    @Hook
    def veto(user):
        """Force SQLite to roll back automatically on a non-busy error."""
        return 1

    # Cover partial reader setup as well as a failed assertion.
    try:
        require(not lib.sqlite3_open(path, c.byref(reader)), "open reader")
        # A veto must reach the commit hook without a reader lock.
        if mode == "veto":
            lib.sqlite3_commit_hook(db, veto, None)
        # Pin the shared lock before tracing the writer's publication.
        else:
            read = b"BEGIN; SELECT k FROM rx"
            require(not lib.sqlite3_exec(reader, read, None, None, None), "reader lock")
        require(not lib.sqlite3_trace_v2(db, 1, record, None), "trace")
        require(not lib.sqlite3_set_authorizer(db, authorize, None), "authorizer")
        start = time.monotonic()
        ok = lib.rx_commit(store)
        elapsed = time.monotonic() - start
        require(ok == (mode == "release"), (mode, sql))
        require(bool(lib.sqlite3_get_autocommit(db)) == (mode != "deny"), mode)
        count = sql.count(b"COMMIT")
        # A veto must never cause a retry or a second rollback.
        if mode == "veto":
            require(sql == [b"COMMIT"], sql)
        # Releasing the reader must complete the original transaction.
        elif mode == "release":
            require(releases == [0] and sql == [b"COMMIT"] * 3, sql)
        # The authorizer rejects ROLLBACK before it reaches the trace.
        else:
            require(1 < count <= 33 and 0.030 <= elapsed < 0.5, (count, elapsed))
            suffix = [] if mode == "deny" else [b"ROLLBACK"]
            require(sql == [b"COMMIT"] * count + suffix, sql)
        print(mode, count, round(elapsed * 1000, 2), "ms")
    # Release both connections before checking either close result.
    finally:
        reader_error = lib.sqlite3_close(reader)
        writer_closed = lib.rx_close(store)
        require(not reader_error and writer_closed, "close connections")
    # A duplicate insert fails after open and acquisition of the writer lock.
    if ok:
        require(not lib.rx_begin(path, len(path) + 1, store), "duplicate setup")
        require(not any(store.raw), "failed setup retained writer")
    require(lib.rx_reopen(path, len(path) + 1), "native reopen")
    with closing(sqlite3.connect(file)) as check:
        rows = check.execute("SELECT k,v FROM rx").fetchall()
        require(rows == ([(b"key", b"value")] if ok else []), (mode, rows))


def exercise(lib, out):
    """Use one SQLite build for both sides of the shared lock."""
    lib.rx_store_size.restype = c.c_uint64
    lib.rx_begin.argtypes = [c.c_char_p, c.c_uint64, c.c_void_p]
    lib.rx_begin.restype = c.c_void_p
    lib.rx_reopen.argtypes = [c.c_char_p, c.c_uint64]
    lib.rx_close.argtypes = lib.rx_commit.argtypes = [c.c_void_p]
    lib.rx_close.restype = lib.rx_commit.restype = lib.rx_reopen.restype = c.c_bool
    lib.sqlite3_set_authorizer.argtypes = [c.c_void_p, Authorize, c.c_void_p]
    lib.sqlite3_trace_v2.argtypes = [c.c_void_p, c.c_uint, Trace, c.c_void_p]
    lib.sqlite3_commit_hook.argtypes = [c.c_void_p, Hook, c.c_void_p]
    lib.sqlite3_commit_hook.restype = c.c_void_p
    lib.sqlite3_get_autocommit.argtypes = [c.c_void_p]
    # Give each outcome an independent archive.
    for mode in ("release", "expire", "deny", "veto"):
        case(lib, out / f"{mode}.sqlite", mode)


# Keep legacy commit checks explicit until the last SQLite consumer retires.
if __name__ == "__main__":
    from pathlib import Path
    from fixture_runner import BUILD, build_library, workspace

    with workspace() as directory:
        out = Path(directory)
        image = build_library(out, Path(__file__).with_suffix(".xlls"), [],
                              level="-O3", libraries=(BUILD / "sqlite3.o",))
        exercise(image, out)
