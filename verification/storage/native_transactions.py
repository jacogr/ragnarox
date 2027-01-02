# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise exact transaction and acknowledgment semantics without an SQL engine."""

import argparse
import ctypes as c
from pathlib import Path

from fixture_runner import build_library, workspace
from resident import IDENTITY, Owner, ZERO, bind, encode, require, tip, unchanged
from restart import read_native_stopped

# Values differ from keys so a seek cannot satisfy the oracle by returning data.
BINARY = [(k, bytes([i]), False) for i, k in enumerate((b"\xff", b"L\0\xff", b"M", b"L\0", b""), 1)]


def library(out, level):
    """Reuse the actual owner layout and add just the additional probes."""
    lib = bind(build_library(out, Path(__file__).with_suffix(".xlls"), [], level=level))
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_native_seek.argtypes = [ptr, ptr, size, ptr, size, ptr, size]
    lib.rx_native_empty.argtypes = [ptr, ptr, size]
    lib.rx_native_empty.restype = lib.rx_native_seek.restype = c.c_int64
    lib.rx_native_lose.argtypes = [ptr]
    lib.rx_native_lose.restype = None
    return lib


def first(rows):
    """Encode the first header directly from the requested operation order."""
    payload = encode(rows)
    return tip(1, 213 + len(payload), ZERO[-32:], payload)


def ordered(lib, root):
    """Open independently written rows and check unsigned lexical bounds."""
    root.mkdir()
    db = root / "db"
    db.mkdir()
    (db / "lock").touch()
    head = first(BINARY)
    (db / "tip").write_bytes(head)
    (db / "log").write_bytes(head + encode(BINARY))
    owner = Owner(lib, root)
    keys = sorted(key for key, _, _ in BINARY)
    bounds = keys + [b"L", b"L\0\0", b"L\1", b"\x80", b"\xff\0"]

    def seek(lo, hi, capacity):
        """Keep the caller's destination and return code distinct on failure."""
        dst = c.create_string_buffer(4)
        code = lib.rx_native_seek(owner.p, lo, len(lo), hi, len(hi), dst, capacity)
        return code, dst.raw

    with unchanged(root):
        owner.open(head)
        require(seek(b"", b"", 4)[0] == -1, "inactive seek")
        require(lib.begin(owner.p, False), "reader")
        # Cover equal and inverted bounds as well as binary prefix extensions.
        for lo in bounds:
            # Vary the exclusive ceiling independently for each starting key.
            for hi in bounds:
                key = next((k for k in keys if k >= lo and (not hi or k < hi)), None)
                n = len(key) if key is not None else 0
                code, data = seek(lo, hi, n)
                require(code == (0 if key is None else n + 1) and data[:n] == (key or b""), (lo, hi))
        require(lib.finish(owner.p, True), "read finish")
        require(lib.begin(owner.p, False), "short seek")
        require(seek(b"L\0\0", b"M", 2)[0] == -1, "short destination")
        require(not lib.finish(owner.p, False), "short abort")
        require(lib.begin(owner.p, False), "retry")
        require(seek(b"L\0\0", b"M", 4) == (4, b"L\0\xff\0"), "retry result")
        require(lib.finish(owner.p, True), "retry finish")
        owner.close()
        require(seek(b"", b"", 4)[0] == -1, "closed seek")


def transactions(lib, root):
    """Require writer exclusion, poison rollback and replacement across a cold reopen."""
    root.mkdir()
    owner, other = Owner(lib, root), Owner(lib, root)
    owner.open(create=True)
    require(not lib.put(owner.p, b"a", 1, b"lost", 4, False), "inactive write")
    rows = [(b"a", b"data", False), (b"z", b"", False)]
    require(owner.put(rows) == 2, "initial insert")
    head = first(rows)
    with unchanged(root):
        owner.verify({b"a": b"data", b"z": b""})
        require(lib.begin(owner.p, False), "read")
        other.open(head, reject=True)
        require(not lib.begin(owner.p, True), "nested")
        # The same zero capacity has three distinct results.
        for key, code in ((b"a", -1), (b"z", 1), (b"c", 0)):
            require(lib.rx_native_empty(owner.p, key, len(key)) == code, "empty destination")
        require(not lib.put(owner.p, b"c", 1, b"x", 1, True), "reader write")
        require(not lib.finish(owner.p, False), "abort reader")
        require(owner.put([(b"c", b"x", False), rows[0]], fail=True) == 1, "poison rollback")
        require(lib.begin(owner.p, True), "explicit abort")
        require(lib.put(owner.p, b"blocked", 7, b"x", 1, False), "stage")
        # A competing owner must not see the staged prefix or displace its writer.
        other.open(head, reject=True)
        require(not lib.begin(owner.p, False), "nested read")
        require(not lib.finish(owner.p, False), "abort writer")
        require(lib.state(owner.p, head, 2, 1, False), "unchanged prefix")
    update = [(b"a", b"next", True)]
    require(owner.put(update) == 1, "replacement")
    owner.close()
    end = 426 + len(encode(rows)) + len(encode(update))
    latest = tip(2, end, head[-32:], encode(update))
    visible = {b"a": b"next", b"z": b""}
    require(read_native_stopped(root, store_id=IDENTITY, trusted_tip=latest) == visible, "stopped rows")
    other.open(latest)
    require(other.put([rows[0]], fail=True) == 0, "immutable after reopen")
    other.verify(visible)
    other.close()


def capacity(lib, root):
    """Distinguish local staging rollback from failure in the physical publisher."""
    rows = [(b"a", b"x", False), (b"b", b"y", False)]
    size = len(encode(rows))
    exact = (213 + size, len(rows), size)
    # Exhaust one resource at a time, then prove the exact fit commits.
    for index, name in enumerate(("log", "rows", "stage", "exact")):
        path = root / name
        path.mkdir()
        owner = Owner(lib, path)
        owner.open(create=True, limits=tuple(n - int(i == index) for i, n in enumerate(exact)))
        # A complete transaction must survive even with zero spare capacity.
        if name == "exact":
            require(owner.put(rows) == 2, name)
            require(lib.state(owner.p, first(rows), 2, 1, False), name)
            owner.close()
            require(read_native_stopped(path, store_id=IDENTITY, trusted_tip=first(rows))
                    == {b"a": b"x", b"b": b"y"}, name)
            continue
        physical = name == "log"
        with unchanged(path):
            require(owner.put(rows, fail=True) == (2 if physical else 1), name)
            # The resident log bound fences before the inner publisher is called.
            require(lib.state(owner.p, ZERO, 2 if physical else 0, 0, physical), name)
            # Only a failure before publication permits another transaction.
            if physical:
                require(not lib.begin(owner.p, True), name)
            # A local rejection releases the transaction without fencing.
            else:
                require(lib.begin(owner.p, False) and lib.finish(owner.p, True), name)
            owner.close()


def outcome(lib, root, mode):
    """Separate definite abort, refused publication, lost reply and acknowledged commit."""
    root.mkdir()
    owner = Owner(lib, root)
    owner.open(create=True, fault=mode == "refused")
    rows = [(b"key", b"value", False)]
    # Report failure after the normal file and namespace barriers.
    if mode == "lost":
        lib.rx_native_lose(owner.p)
    success = mode == "accepted"
    require(owner.put(rows, fail=not success) == 1, "single write")
    head = first(rows)
    require(lib.state(owner.p, head if success else ZERO, 1, 1, not success), "one dispatch")
    # Neither failure authorizes a second transaction on this owner.
    if not success:
        require(not lib.begin(owner.p, True) and not lib.begin(owner.p, False), "fence")
    owner.close()
    expected = ZERO if mode == "refused" else head
    visible = {} if mode == "refused" else {b"key": b"value"}
    require(read_native_stopped(root, store_id=IDENTITY, trusted_tip=expected) == visible, mode)
    owner.open(head if mode == "refused" else ZERO, reject=True)
    owner.open(expected)
    owner.verify(visible)
    owner.close()


def exercise(level):
    """Run each scenario in a fresh private store."""
    with workspace() as tmp:
        out = Path(tmp)
        lib = library(out, level)
        ordered(lib, out / "ordered")
        transactions(lib, out / "transactions")
        capacity(lib, out)
        # A failed caller may have either physical outcome.
        for mode in ("accepted", "refused", "lost"):
            outcome(lib, out / mode, mode)
        print(level, "native transaction controls passed")


# Keep imports free of fixture execution.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    exercise("-O" + parser.parse_args().level)
