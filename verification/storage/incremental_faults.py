#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise fork isolation, malformed records and non-genesis process exit."""

import argparse
from collections import defaultdict
import ctypes as c
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from incremental import BUILD, PROFILE, PathBuffer, Version, bridge, digest, encode, opened, require, tree

A, B, C = bytes(31), bytes(30) + b"\1", b"\xff" * 31
SPACE = (16, 65536)


def fixture():
    """Create two equal-root siblings, an empty child and a no-op descendant."""
    versions, records, states = [], [], []
    # Two distinct hashes share the same parent and exact posterior.
    for i, (parent, rows) in enumerate(((None, {A: b"old", B: b"value"}), (0, {A: b""}),
                                       (0, {A: b""}), (1, {}), (2, {A: b""}))):
        path = () if parent is None else versions[parent].path
        prefix = bytes(64) if parent is None else versions[parent].target[:64]
        wire = prefix + bytes([i])
        prior = {} if parent is None else states[parent]
        edits = [(k, rows.get(k)) for k in sorted(prior.keys() | rows.keys()) if prior.get(k) != rows.get(k)]
        root = tree(rows)[0]
        record = encode(wire, root, len(path), edits)
        target = digest(wire) + root + digest(wire) + bytes([len(path)])
        versions.append(Version(target, path + (i,), len(record), len(rows), len(edits)))
        records.append(record)
        states.append(rows)
    return versions, records, states


def attempt(path, run, index, data, expected, target=None, capacity=None):
    """Check that an unsuccessful write leaves the caller's cursor intact."""
    before = bytes(path.path)
    version = path.versions[index]
    # The input must remain pinned across successful steps and retries.
    require(path.offset + len(data) <= len(path.storage), "test input exceeds path")
    address = c.byref(path.storage, path.offset)
    c.memmove(address, data, len(data))
    ok = path.lib.rx_step(run, path.path, target or version.target, address, len(data), path.edits,
                          path.capacity if capacity is None else capacity, True)
    require(ok == expected, ("unexpected result", index, expected))
    # Advance only after a successful transaction.
    if ok:
        path.current = index
        path.offset += len(data)
    # A bad commitment or failed backend insert cannot advance the prefix.
    else:
        require(before == bytes(path.path), "changed cursor on failure")


def check(path, run, index, states):
    """Resolve the selected lineage and compare all ordered leaves."""
    path.recover(run, index)
    path.materialize()
    actual = [(bytes(r.key), c.string_at(r.data, r.length)) for r in path.rows[:len(states[index])]]
    require(actual == sorted(states[index].items()), "fork state mismatch")


def session(lib, native, create, directory, versions):
    """Use a fixed synthetic store identity within a new private directory."""
    identity = digest(b"instance") + versions[0].target[:32] + PROFILE + bytes(1)
    return opened(lib, native, create, directory, identity, versions, defaultdict(list), space=SPACE)


def controls(lib, native, directory):
    """Reject malformed frames before insertion and recover after every fork."""
    versions, records, states = fixture()
    path = PathBuffer(lib, versions)
    with session(lib, native, True, directory, versions) as run:
        attempt(PathBuffer(lib, versions, 1), run, 0, records[0], False)
        attempt(path, run, 1, records[1], False)
        attempt(path, run, 0, records[0], True)
        target = versions[1].target
        wire = versions[0].target[:64] + b"\1"
        root = target[32:64]
        child = records[1]
        bad = child[:-32] + b"!"
        # Include checksum-valid structural errors and invalid changes.
        for data in (child[:-1], bad + digest(bad), encode(wire, root, 1, [(C, None)]),
                     encode(wire, root, 1, [(B, None), (A, b"")]),
                     encode(wire, root, 1, [(A, b""), (A, b"")]),
                     encode(wire, root, 1, [(A, b"wrong")]), encode(wire, root, 1, []),
                     encode(wire[:-1] + b"!", root, 1, [(A, b""), (B, None)])):
            attempt(path, run, 1, data, False)
        # A caller cannot splice a different prior root onto this parent hash.
        wrong = wire[:32] + bytes(32) + wire[64:]
        altered = encode(wrong, root, 1, [(A, b""), (B, None)])
        attempt(path, run, 1, altered, False, digest(wrong) + root + digest(wrong) + bytes([1]))
        # Recompute the checksum so the parser itself must reject the wrong version.
        unknown = b"RXD2" + child[4:-32]
        attempt(path, run, 1, unknown + digest(unknown), False)
        attempt(path, run, 1, child, False, capacity=1)
        attempt(path, run, 1, child, True)
        # A child of the other sibling has the right prior root but wrong hash.
        attempt(path, run, 4, records[4], False)
        attempt(path, run, 3, records[3], True)
        check(path, run, 0, states)
        attempt(path, run, 1, child, False)
        attempt(path, run, 2, records[2], True)
        attempt(path, run, 4, records[4], True)
    with session(lib, native, False, directory, versions) as run:
        # Shuffle across siblings and revisit the checkpoint.
        for i in (4, 3, 0, 2, 1):
            check(path, run, i, states)
    # Damage a committed child on an isolated SQLite copy of the experiment.
    if not native:
        import sqlite3

        db = sqlite3.connect(directory / "rx.db")
        with db:
            db.execute("update rx set v=? where k=?", (records[2], versions[1].target[:32]))
        db.close()
        with session(lib, native, False, directory, versions) as run:
            check(path, run, 0, states)
            unavailable(path, run, 1)
            check(path, run, 4, states)


def unavailable(path, run, index):
    """Reject missing or substituted bytes while leaving the verified prefix usable."""
    before = bytes(path.path)
    v = path.versions[index]
    require(not path.lib.rx_step(run, path.path, v.target, c.byref(path.storage, path.offset),
                                 v.size, path.edits, path.capacity, False), "unexpected child")
    require(before == bytes(path.path), "failed read replaced prefix")
    path.materialize()


def worker(lib, directory, native, before):
    """Die after staging or committing a successor of a durable non-genesis state."""
    versions, records, _ = fixture()
    path = PathBuffer(lib, versions)
    with session(lib, native, True, directory, versions) as run:
        attempt(path, run, 0, records[0], True)
        attempt(path, run, 1, records[1], True)
        # The before case exits inside the native transaction boundary.
        if before:
            lib.rx_interrupt.argtypes = [c.c_void_p]
            lib.rx_interrupt.restype = None
            lib.rx_interrupt(run)
        attempt(path, run, 3, records[3], True)
        os._exit(78)


def main():
    """Run isolated processes so no cleanup code can repair an interrupted write."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    scratch = Path(args.worker[0]).parent if args.worker else BUILD
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        base = Path(tmp)
        lib = bridge(base, "-O" + args.level, Path(__file__).with_suffix(".xlls"))
        # The worker exits without unwinding. Place all its scratch under the parent's directory.
        if args.worker:
            directory, adapter, when = args.worker
            worker(lib, Path(directory), adapter == "native", when == "before")
        versions, _, states = fixture()
        # Run identical operations on separate adapter directories.
        for adapter in ("sqlite", "native"):
            native = adapter == "native"
            directory = base / adapter
            directory.mkdir()
            controls(lib, native, directory)
            # Verify the exact surviving path on both sides of publication.
            for when in ("before", "after"):
                store = base / (adapter + when)
                store.mkdir()
                cmd = [sys.executable, "-B", __file__, "--level", args.level, "--worker", store, adapter, when]
                result = subprocess.run(cmd, timeout=60)
                require(result.returncode == (77 if when == "before" else 78), "worker missed boundary")
                path = PathBuffer(lib, versions)
                with session(lib, native, False, store, versions) as run:
                    check(path, run, 1, states)
                    # Only the acknowledged child may survive.
                    if when == "before":
                        unavailable(path, run, 3)
                    else:
                        check(path, run, 3, states)
            print(args.level, adapter, "incremental fork and interruption controls passed", flush=True)


# Worker selection must be explicit.
if __name__ == "__main__":
    main()
