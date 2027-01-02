# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline, unsigned Tiny voter ownership and exact snapshot checks."""

from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from structural import digest, fixture_key, fork
from bandercheck import views

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/storage"))
from restart import TIP_SIZE, read_native_stopped, replay_native, require, sealed
from verify import build_library


def bind(lib):
    """Describe only the unsigned operations used by this fixture."""
    ptr, flag, size = c.c_void_p, c.c_bool, c.c_uint64
    lib.rx_native_size.argtypes = []
    lib.rx_native_size.restype = size
    # The first argument always borrows the same stationary voter.
    for fn, args in (
        (lib.rx_native_open, [c.c_int, flag, flag, ptr, ptr]),
        (lib.rx_native_start, [ptr, flag]),
        (lib.rx_native_head, [ptr]),
        (lib.rx_native_match, [ptr, size]),
        (lib.rx_native_fault, [ptr, flag]),
        (lib.rx_native_close, []),
        (lib.rx_live_status, [size, size, size]),
    ):
        fn.argtypes = [ptr, *args]
        fn.restype = flag
    return lib


@contextmanager
def owner(lib, path, identity, tip, *, create=False, inspect=False, refuse=False):
    """Retain a fresh allocation through checked release even on assertion failure."""
    obj = c.create_string_buffer(lib.rx_native_size())
    admitted = False
    # Retire an admitted lease even if the borrowed descriptor fails to close.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        # Borrow the parent only during admission.
        try:
            admitted = lib.rx_native_open(obj, fd, create, inspect, identity, tip)
        # The resident has its own file description.
        finally:
            os.close(fd)
        require(admitted != refuse, "resident admission")
        yield obj if admitted else None
    # A refused transaction is never evidence of a successful shutdown.
    finally:
        # Rejected candidates never yield a live lease.
        if admitted:
            require(lib.rx_native_close(obj), "close or stale alias")


def descriptor_failure(lib, path, identity, head, stale):
    """Propagate parent-close failure and retire only successfully admitted leases."""
    close = os.close
    failure = OSError("borrowed parent close")

    def fail(fd):
        """Consume the real descriptor before reporting the injected error."""
        close(fd)
        raise failure

    # A stale pin refuses admission before the parent descriptor is released.
    for pin, expected in ((head, 1), (stale, 0)):
        with patch.object(lib, "rx_native_close", wraps=lib.rx_native_close) as release:
            # Inject only at the host boundary, leaving native cleanup intact.
            try:
                with patch.object(os, "close", fail), owner(lib, path, identity, pin):
                    raise ValueError("unexpected owner after descriptor failure")
            # Preserve the original error instead of retrying an already consumed fd.
            except OSError as exc:
                require(exc is failure, "parent close error")
            require(release.call_count == expected, "native close count")


def controller(lib, obj):
    """Capture a quiescent head directly from the writer before inspecting any files."""
    head = c.create_string_buffer(TIP_SIZE)
    require(lib.rx_native_head(obj, head), "controller unavailable")
    return head.raw


def active(path, identity, head):
    """Replay through a private descriptor while the only writer is quiescent."""
    require(sealed(head)[:101] == b"RXT1" + identity, "active identity")
    db = path / "db"
    require((db / "tip").read_bytes() == head, "active tip")
    with (db / "log").open("rb", buffering=0) as log:
        rows = replay_native(log.fileno(), identity, head)
    require((db / "tip").read_bytes() == head, "tip moved")
    return rows


def matches(lib, obj, rows):
    """Demand all ordered rows and exhaustion under one read transaction."""
    lower = b""
    fields = []
    # The least possible strict successor is the original key plus a zero byte.
    for key, value in sorted(rows.items()):
        fields.extend((lower, key, value))
        lower = key + b"\0"
    return lib.rx_native_match(obj, views(*fields, lower), len(rows))


def competing(path):
    """A second process must fail to acquire the active writer's actual gate."""
    code = """
import fcntl, sys
with open(sys.argv[1], 'rb') as gate:
    # Contend without blocking the owner.
    try:
        fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
    # Only lock contention proves exclusion.
    except BlockingIOError:
        sys.exit(0)
    sys.exit(1)
"""
    subprocess.run([sys.executable, "-B", "-c", code, path / "db/lock"], check=True)


def exercise(lib, path):
    """Start an unsigned structural fork and recover exclusively under independent pins."""
    path.mkdir(mode=0o700)
    blocks = list(fork(fixture_key, bytes(range(192))))
    fields = views(*(v for i, (h, root, chapter, _, history) in enumerate(blocks)
                     for v in (h + (bytes(8) if i else b""), root, chapter, history)))
    identity = os.urandom(32) + digest(blocks[0][0]) + digest(b"native voter Tiny") + bytes(1)
    anchor = b"RXT1" + identity + bytes(48) + digest(b"")
    initial = anchor + digest(anchor)
    with owner(lib, path, identity, initial, create=True) as obj:
        require(controller(lib, obj) == initial and matches(lib, obj, {}), "initial state")
        require(lib.rx_native_start(obj, fields, True), "seed")
        head = controller(lib, obj)
        require(int.from_bytes(head[101:109], "little") == 7, "five imports, selection and start")
        rows = active(path, identity, head)
        require(rows and matches(lib, obj, rows), "active snapshot")
        key = max(rows)
        require(not matches(lib, obj, {**rows, key: b"bad"}), "wrong value")
        require(not matches(lib, obj, {k: v for k, v in rows.items() if k != key}), "missing tail")
        competing(path)
        require(lib.rx_live_status(obj, 0, 0, 1), "initial round")
        require(controller(lib, obj) == head, "status published")
    require(read_native_stopped(path, store_id=identity, trusted_tip=head) == rows, "stopped snapshot")
    descriptor_failure(lib, path, identity, head, initial)
    other = bytes([identity[0] ^ 1]) + identity[1:]
    with owner(lib, path, other, head, refuse=True):
        pass
    with owner(lib, path, identity, initial, refuse=True):
        pass
    with owner(lib, path, identity, initial, inspect=True, refuse=True):
        pass
    with owner(lib, path, identity, head, inspect=True) as obj:
        require(matches(lib, obj, rows), "independent inspection")
    with owner(lib, path, identity, head) as obj:
        require(lib.rx_native_start(obj, fields, False), "reopen")
        require(lib.rx_live_status(obj, 0, 0, 1), "recovered round")
        require(controller(lib, obj) == head and matches(lib, obj, rows), "reopen changed state")
        mutation = views(key, b"refused")
        require(lib.rx_native_fault(obj, mutation, False), "staging refusal")
        require(matches(lib, obj, rows) and controller(lib, obj) == head, "rollback")
        require(lib.rx_native_fault(obj, mutation, True), "publication fence")
        require(not lib.rx_native_head(obj, c.create_string_buffer(TIP_SIZE)), "uncertain head")
    require(read_native_stopped(path, store_id=identity, trusted_tip=head) == rows, "fault recovery")


def main():
    """Link the native fixture without SQLite and keep all data private."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        out = Path(directory)
        lib = bind(build_library(out, HERE / "native_voter.xlls", []))
        exercise(lib, out / "voter")
    print("unsigned Tiny native voter snapshots and owner controls passed")


# Keep imports free of builds and owner creation.
if __name__ == "__main__":
    main()
