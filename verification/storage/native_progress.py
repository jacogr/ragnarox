# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify native progress across restart and isolated, resealed application damage."""

import ctypes as c
from pathlib import Path

from fixture_runner import build_library, workspace
from fork_archive import GENESIS, catalog, identity, imports, journal, seal
from packing import tree
from prefix import le, tip
from resident import Owner, bind, require, unchanged
from restart import read_native_stopped

LIMITS = 32768, 64, 32768


def script(seed):
    """Derive the fork, selected anchor and every progress decision independently."""
    txs, targets = imports(b"left")
    left = targets[1]
    txs.append([(b"M", catalog(3, 4, left, True), True)])
    prior = bytes(40)
    genesis_root = tree({bytes(31): b"genesis"})[0]
    left_root = tree({bytes(31): b"left"})[0]
    # Start, advance, catch up and commit a handoff to the new authority.
    decisions = [(0, 1, 0, b""), (0, 2, 1, b""), (0, 5, 3, b"jump"), (1, 1, 2, b"proof")]
    for revision, (epoch, number, kind, wire) in enumerate(decisions, 5):
        anchor, root = (left, left_root) if epoch else (GENESIS, genesis_root)
        active = GENESIS + le(epoch) + le(number) + root
        key = b"RXGJ" + le(revision)
        row = seal(key + prior + active + anchor + root + bytes([kind]) + wire)
        prior = le(revision) + row[-32:]
        txs.append([(b"F", seal(b"RXGF1" + active), revision > 5),
                    (key, row, False), (b"RXGF", seal(b"RXGF" + prior), revision > 5),
                    (b"M", catalog(3, revision, left, True, anchor), True)])
        # Retry controls need only the initialized selector.
        if seed:
            break
    return txs, left, genesis_root


def damaged(lib, path, store_id, txs, key, remove, seed):
    """Keep the physical chain valid while changing exactly one logical key."""
    edits = []
    # Remove all revisions of an absent key to avoid exposing a predecessor.
    for index, tx in enumerate(txs):
        changes = []
        # Preserve every unrelated byte, including operation flags and order.
        for k, v, replace in tx:
            # Partial initialization retains the other control row.
            if k == key and remove:
                continue
            # Corrupt only the final version for the checksum cases.
            if k == key and index == len(txs) - 1:
                v = bytes(len(v))
            changes.append((k, v, replace))
        edits.append(changes)
    head, rows, log = journal(store_id, edits)
    _, expected, _ = journal(store_id, txs)
    # Check the final map independently of the scripted edits.
    if remove:
        del expected[key]
    # The damaged value keeps its valid physical length.
    else:
        expected[key] = bytes(len(expected[key]))
    require(rows == expected, "damage scope")
    path.mkdir()
    db = path / "db"
    db.mkdir()
    (db / "lock").touch()
    (db / "tip").write_bytes(head)
    (db / "log").write_bytes(log)
    require(read_native_stopped(path, store_id=store_id, trusted_tip=head) == rows, key)
    with unchanged(path):
        owner = Owner(lib, path)
        owner.open(head, identity=store_id, limits=LIMITS)
        # Reinitialization must preserve the surviving row and revision five.
        if seed:
            # Try the original, next-round and next-set requests.
            for election, number in ((0, 1), (0, 2), (1, 1)):
                require(lib.rx_progress_retry(owner.p, election, number) == 0, (key, election, number))
        # Only progress may fail. A catalog failure has its own status.
        else:
            require(lib.rx_progress_read(owner.p) == 0, key)
        require(lib.state(owner.p, head, sum(map(len, edits)), 0, False), key)
        owner.close()


def exercise(level="-O3"):
    """Check cold opens against the independent receipt before trying any damage."""
    with workspace() as tmp:
        out = Path(tmp)
        image = build_library(out, Path(__file__).with_name("progress.xlls"),
                              ["-I", "rx-storage-tests=verification/storage"], level=level)
        lib = bind(image)
        ptr = c.c_void_p
        lib.rx_progress.argtypes = [ptr, c.c_bool]
        lib.rx_progress.restype = lib.rx_progress_chain.restype = c.c_bool
        lib.rx_progress_chain.argtypes = [ptr, ptr, ptr]
        lib.rx_progress_read.argtypes = [ptr]
        lib.rx_progress_retry.argtypes = [ptr, c.c_uint64, c.c_uint64]
        lib.rx_progress_read.restype = lib.rx_progress_retry.restype = c.c_int64
        # Validate each authentic prefix before using its derived negative inputs.
        for seed in (True, False):
            path = out / ("seed" if seed else "complete")
            path.mkdir()
            store_id = identity()
            txs, left, wrong = script(seed)
            head, rows, log = journal(store_id, txs)
            owner = Owner(lib, path)
            owner.open(tip(store_id, 0, 0, bytes(32), b""), create=True, identity=store_id, limits=LIMITS)
            require(lib.rx_progress(owner.p, seed), "transitions")
            require(lib.state(owner.p, head, sum(map(len, txs)), len(txs), False), "receipt")
            owner.close()
            require(read_native_stopped(path, store_id=store_id, trusted_tip=head) == rows, "rows")
            require((path / "db/log").read_bytes() == log, "journal")
            cases = [(b"F", True), (b"RXGF", True)]
            # The full sequence also checks corrupt references and a corrupt decision.
            if not seed:
                cases.extend([(b"RXGF", False), (b"RXGJ" + le(8), False)])
            # Reopen the intact control independently for each fault.
            for i, (key, remove) in enumerate(cases):
                with unchanged(path):
                    owner.open(head, identity=store_id, limits=LIMITS)
                    # Verify every predecessor, including the rejected digest.
                    if not seed:
                        require(lib.rx_progress_chain(owner.p, left, wrong), "history")
                        require(lib.rx_progress_read(owner.p) == 1, "proof")
                    owner.close()
                damaged(lib, out / f"{seed}-{i}", store_id, txs, key, remove, seed)
        print(level, "native progress and damage checks passed")


# Allow focused checks without importing any legacy drivers.
if __name__ == "__main__":
    exercise()
