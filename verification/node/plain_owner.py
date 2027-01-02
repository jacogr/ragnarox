# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the isolated ordinary owner without starting any listeners."""

import ctypes as c
import fcntl
from hashlib import sha256
import multiprocessing
import os
from pathlib import Path
import socket
import tempfile

from native_start import GENESIS, GEOMETRY, ROOT, anchor, digest, expected, history, le, require, seal
from faults import instrument

INSTANCE = digest(b"private disposable plain fixture")
LEGACY = ("node.sqlite", "node.sqlite-journal", "node.sqlite-wal", "node.sqlite-shm")


def bind(path):
    """Load an independent copy of the test bridge in each process."""
    lib = c.CDLL(str(path))
    ptr, n = c.c_void_p, c.c_uint64
    lib.rx_arm.argtypes = [n, c.c_int]
    lib.rx_arm.restype = None
    lib.rx_nonroot.argtypes = [c.c_int]
    lib.rx_nonroot.restype = c.c_bool
    lib.rx_plain_row.restype = n
    lib.rx_plain.argtypes = [c.c_int, ptr, n, c.c_bool, ptr, n, ptr, n, ptr, n, ptr, n, ptr]
    lib.rx_plain.restype = c.c_bool
    return lib


def snapshot(root):
    """Preserve caller files, reserved names, socket inodes and link text on refusal."""
    state = {}
    # Never open a socket or follow an unrelated link.
    for path in root.rglob("*"):
        info = path.lstat()
        value = None
        # The link target is also checked independently outside the root.
        if path.is_symlink():
            value = os.readlink(path)
        # Compare actual file contents including all native members.
        elif path.is_file():
            value = path.read_bytes()
        state[path.relative_to(root)] = (info.st_ino, info.st_mode, value)
    return state


def invoke(lib, root, cfg, create, label, replay, rows, size, barrier=False, unfinished=False):
    """Pass fresh, disjoint allocations and a borrowed unlocked directory descriptor."""
    buffers = [c.create_string_buffer(n) for n in (replay, rows * lib.rx_plain_row(), size)]
    seen = (c.c_uint64 * 2)(0, int(unfinished))
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        lib.rx_arm(int(barrier), 1)
        actual = lib.rx_plain(fd, cfg, len(cfg), create, label, len(label), buffers[0], replay,
                              buffers[1], rows, buffers[2], size, seen)
    finally:
        os.close(fd)
    return actual, seen


def cold(path, root, config):
    """Recover in a fresh process with configuration alone, without any inherited head."""
    lib = bind(path)
    actual, seen = invoke(lib, root, config, False, b"", len(config)-5+297+1055, 6, 0)
    require(actual and seen[0] == 1, "cold restart")


def exercise(path, work):
    """Test checked creation, repeated read-only recovery, exclusion and failure cleanup."""
    lib = bind(path)
    config = b"RXN1\0" + anchor()
    profile = sha256(b"ragnarox/node/profile/v1\x01" + GEOMETRY + digest(config)).digest()
    identity = INSTANCE + GENESIS + profile + b"\0"
    batches = expected(config)
    head, log = history(identity, batches)
    staging = len(log) - 426
    root = work / "data"
    root.mkdir(mode=0o700)
    # Exercise only the identity predicate. Darwin's /tmp may resolve under /private.
    for name in ("/", "/.", "/tmp/..", "/tmp/../..", root):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY)
        try:
            require(lib.rx_nonroot(fd) == (not os.path.samefile(name, "/")), name)
        finally:
            os.close(fd)
    native = root / "native"
    db = native / "db"
    target = work / "target"
    target.write_bytes(b"untouched")
    (root / "unrelated").symlink_to(target)
    (root / "bad.rxn").write_bytes(config[:-1])
    caller = snapshot(root)

    def attempt(ok, *, create=False, cfg=config, instance=INSTANCE, replay=len(log), rows=6,
                stage=None, barrier=False, unfinished=False):
        """Require the exact admission result, callback count and unchanged failed state."""
        before = snapshot(root)
        label = instance if create else b""
        size = (staging if create else 0) if stage is None else stage
        actual, seen = invoke(lib, root, cfg, create, label, replay, rows, size, barrier, unfinished)
        require(actual == ok and seen[0] == int(unfinished or (ok and not create)), (create, actual, seen[0]))
        # A failed parent sync deliberately leaves an empty child for inspection.
        if not (create and (ok or barrier)):
            require(snapshot(root) == before, "unexpected archive change")
        require(target.read_bytes() == b"untouched" and caller.items() <= snapshot(root).items(), "caller")

    attempt(False)
    attempt(False, create=True, cfg=config[:-1])
    attempt(False, create=True, instance=INSTANCE[:-1])
    attempt(False, create=True, replay=len(log)-1)
    attempt(False, create=True, rows=5)
    attempt(False, create=True, stage=staging-1)
    # Even dangling reserved names must not be followed or silently replaced.
    for name in (*LEGACY, "native", "mcp.sock"):
        entry = root / name
        entry.symlink_to(work / "absent")
        attempt(False, create=True)
        attempt(False)
        entry.unlink()
    attempt(False, create=True, barrier=True)
    require(native.is_dir() and not list(native.iterdir()), "parent sync")
    attempt(False, create=True)
    attempt(False)
    native.rmdir()
    attempt(True, create=True)
    require((db / "tip").read_bytes() == head and (db / "log").read_bytes() == log, "canonical init")
    attempt(False, create=True)
    before = snapshot(root)
    worker = multiprocessing.get_context("spawn").Process(target=cold, args=(path, root, config))
    worker.start()
    worker.join()
    require(worker.exitcode == 0 and snapshot(root) == before, "cold process")
    attempt(False, unfinished=True)
    attempt(True)
    attempt(False, replay=len(log)-1)
    attempt(False, rows=5)
    attempt(False, stage=1)
    attempt(False, cfg=b"RXN1\x01" + config[5:])
    # All locks must be nonblocking and released on failure.
    for member in (root, native, db / "lock"):
        fd = os.open(member, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            attempt(False)
        finally:
            os.close(fd)
        attempt(True)
    # Mixed stores and wrong-type endpoints cannot reach the callback.
    for name in (*LEGACY, "mcp.sock", "native/extra", "native/db/pending"):
        path = root / name
        path.touch()
        attempt(False)
        path.unlink()
    # Leave private stale socket recovery to MCP after successful verification.
    endpoint = root / "mcp.sock"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(endpoint))
        endpoint.chmod(0o600)
    attempt(True)
    # Keep the physical layout valid while violating clock or eligibility checks.
    catalog = batches[0][4][1][:-32]
    for index, value in ((0, seal(le(1))), (4, seal(catalog[:-1] + b"\0"))):
        changed = batches[0].copy()
        key, _, replace = changed[index]
        changed[index] = (key, value, replace)
        tip, data = history(identity, [changed, batches[1]])
        (db / "tip").write_bytes(tip)
        (db / "log").write_bytes(data)
        attempt(False)
    (db / "tip").write_bytes(head)
    (db / "log").write_bytes(log + b"x")
    attempt(False)
    (db / "log").write_bytes(log)
    attempt(True)


def main():
    """Confine the fixture and every injected fault to a disposable root."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        out = Path(directory)
        path = instrument(out, "-O3", Path(__file__).with_suffix(".xlls"),
                          flags=("-I", "rx-probe=verification/storage"))
        exercise(path, out)
        print("-O3 ordinary native owner passed")


# Importing this helper never opens any archive.
if __name__ == "__main__":
    main()
