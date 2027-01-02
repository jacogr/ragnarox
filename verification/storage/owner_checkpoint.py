#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the native single-checkpoint protocol with an independent disk oracle."""

import argparse
import ctypes as c
from dataclasses import replace
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from incremental import BUILD, PROFILE, require
from owner_reopen import native
from prefix import History, flip
from prefix_pair import directory, expected, locked, prepare
from resume import build
from stream_writer import history


def bind(lib):
    """Expose one native transition and a fixed workspace size."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_trial_size.restype = size
    lib.rx_owner_checkpoint.argtypes = [ptr, c.c_int, ptr, size, ptr, size, c.c_int, ptr]
    lib.rx_owner_checkpoint.restype = c.c_bool
    return native(lib)


def invoke(lib, root, intent, record, stop=0):
    """Borrow only the parent and return exactly the released receipt."""
    scratch = c.create_string_buffer(lib.rx_trial_size())
    result = c.create_string_buffer(282)
    with directory(root) as fd:
        ok = lib.rx_owner_checkpoint(scratch, fd, intent, len(intent), record, len(record), stop, result)
    require(ok == any(bytes(result)), "partial acknowledgment")
    return bytes(result) if ok else None


def provision(lib, root, stale, captures=None):
    """Place an unrelated sibling immediately before a depth-eight checkpoint."""
    case = history(root, "tiny" if captures else "fork", captures)
    h = case.old
    # Signed Tiny keeps its accepted publication order through its first stride.
    if captures:
        last = next(i for i, v in enumerate(h.versions) if len(v.path) == 1 and h.entries[i][97:129] in
                    {p.target[:32] for p in h.versions[:i] if len(p.path) == 8})
        order = list(range(last + 1))
    # The synthetic checkpoint descends from index nine, not the last fork.
    else:
        order = [*range(10), 12, 10]
    positions = {old: new for new, old in enumerate(order)}
    versions = [replace(h.versions[i], path=tuple(positions[j] for j in h.versions[i].path)) for i in order]
    records = [case.records[i] for i in order]
    parents = [h.entries[i][97:129] for i in order]
    prior = History(root, versions[:-1], records[:-1], parents[:-1], PROFILE)
    full = History(root, versions, records, parents, PROFILE)
    n = len(order) - 1
    prepare(lib, prior, records[:-1], n - int(stale), rotate=stale)
    ack = expected(prior, n, int(stale))[1]
    inactive = expected(prior, n - 1, 0)[1] if stale else bytes(282)
    root_hash = next(v.target[32:64] for v in versions[:-1] if v.target[:32] == parents[-1])
    intent = prior.identity + ack + inactive + full.tips[-1] + full.entries[-1] + root_hash
    return intent, records[-1], prior, full


def refuse(lib, root, intent, record):
    """No mutation or receipt is permitted on a rejected preflight."""
    with unchanged(root):
        require(invoke(lib, root, intent, record) is None, "unsafe retry")


def finish(lib, root, args, stale):
    """Require the final pair, retained prior slot and idempotent retry."""
    intent, record, prior, full = args
    target, kept = ("a", "b") if stale else ("b", "a")
    catalog, ack = expected(full, len(full.versions), int(not stale))
    old = expected(prior, len(prior.versions), int(stale))[0]
    require(invoke(lib, root, intent, record) == ack, "missing acknowledgment")
    require((root / "db/log").read_bytes() == full.log and (root / "db/tip").read_bytes() == full.tips[-1],
            "journal mismatch")
    require((root / ("db/rxv." + target)).read_bytes() == catalog and
            (root / ("db/rxv." + kept)).read_bytes() == old and
            (root / "owner/receipt").read_bytes() == ack, "pair mismatch")
    with unchanged(root):
        require(invoke(lib, root, intent, record) == ack, "lost reply")


def boundaries(lib, folder, seed, args, stale):
    """Use identical clean inputs for process death and returned failures."""
    intent, record, prior, full = args
    target = "a" if stale else "b"
    catalog, ack = expected(full, len(full.versions), int(not stale))
    # Every boundary is tested through the same native entry point.
    for stop in [*range(1, 18), *range(-17, 0)]:
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            root = Path(tmp)
            shutil.copytree(seed, root, dirs_exist_ok=True)
            # Positive cuts lose the process and every native handle.
            if stop > 0:
                cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root,
                       intent.hex(), record.hex(), str(stop)]
                require(subprocess.run(cmd).returncode == 77, "missed cut")
            # Negative cuts unwind normally but cannot release a receipt.
            else:
                require(invoke(lib, root, intent, record, stop) is None, "failed reply")
            point = abs(stop)
            log = prior.log + full.tips[-1] if point == 1 else full.log
            tip = prior.tips[-1] if point < 6 else full.tips[-1]
            receipt = intent[97:379] if point < 14 else ack
            require((root / "db/log").read_bytes() == log and (root / "db/tip").read_bytes() == tip
                    and (root / "owner/receipt").read_bytes() == receipt, "wrong boundary")
            slot = root / ("db/rxv." + target)
            # Before rotation the previous inactive expectation must survive.
            if point < 10:
                require(slot.exists() == stale and (not stale or slot.read_bytes() ==
                        expected(prior, len(prior.versions) - 1, 0)[0]), "inactive changed")
            # After rename the whole alternate catalog is visible.
            else:
                require(slot.read_bytes() == catalog, "rotated slot")
            # Any pending evidence, including complete staged bytes, strands the fixture.
            for start, path, data in ((4, "db/pending", full.tips[-1]), (8, "db/rxv.pending", catalog),
                                      (12, "owner/rxv.pending", ack)):
                pending = root / path
                require(pending.exists() == (start <= point <= start + 1), "pending state")
                # Exact temporary contents distinguish partial from synced cuts.
                if pending.exists():
                    require(pending.read_bytes() == (data[:1] if point == start else data), "pending bytes")
            # An old tip with any tail or a pending path has no automatic recovery.
            if point <= 5 or point in (8, 9, 12, 13):
                refuse(lib, root, intent, record)
            # Retry a visible successor without rewriting already installed evidence.
            else:
                installed = [root / "db/log", root / "db/tip"]
                # Rotation must not run twice after catalog rename.
                if point >= 10:
                    installed.append(slot)
                # Receipt rename is the last change even after a lost reply.
                if point >= 14:
                    installed.append(root / "owner/receipt")
                before = [p.stat().st_ino for p in installed]
                finish(lib, root, args, stale)
                require(before == [p.stat().st_ino for p in installed], "duplicate rename")


def controls(lib, folder, seed, args, stale):
    """Challenge the independent intent and locally inconsistent evidence."""
    intent, record, prior, full = args
    with locked(lib, seed):
        refuse(lib, seed, intent, record)
    # Cover identity, prior commitment, inactive expectation, tip, target, parent and prior root.
    for offset in (0, 96, 97, 379, 661, 874, 906, 938, 970, 971, 1003, 1035, 1043):
        refuse(lib, seed, flip(intent, offset), record)
    # Reject noncanonical host bytes before native boolean interpretation.
    for mode in (2, 254, 255):
        refuse(lib, seed, intent[:96] + bytes([mode]) + intent[97:], record)
    refuse(lib, seed, intent[:-1], record)
    refuse(lib, seed, intent, flip(record, -1))
    refuse(lib, seed, intent, record[:-1])
    target, kept = ("a", "b") if stale else ("b", "a")
    catalog, ack = expected(full, len(full.versions), int(not stale))
    inactive = "db/rxv." + target
    selected = "db/rxv." + kept
    # Reject locally valid but unexpected slots, unrelated files and every tail.
    for name, data in ((inactive, catalog), (inactive, expected(prior, 2, 0)[0]), (inactive, b"x"),
                       (selected, None), (selected, flip((seed / selected).read_bytes(), -1)),
                       ("owner/receipt", ack), ("db/tip", full.tips[-1]), ("db/log", prior.log + b"x"),
                       ("db/log", flip(prior.log, 262)), ("db/pending", b"x"),
                       ("db/rxv.pending", b""), ("owner/rxv.pending", b"x")):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            root = Path(tmp)
            shutil.copytree(seed, root, dirs_exist_ok=True)
            path = root / name
            # A missing selected slot cannot be recovered from the other slot.
            if data is None:
                path.unlink()
            # Preserve the challenge through the entire native operation.
            else:
                path.write_bytes(data)
            refuse(lib, root, intent, record)


def mixed(lib, folder, seed, args, stale):
    """No interrupted publication authorizes overwriting unknown evidence."""
    intent, record, prior, full = args
    target, kept = ("a", "b") if stale else ("b", "a")
    catalog, ack = expected(full, len(full.versions), int(not stale))
    # Exercise successor journal only, rotated catalog and lost acknowledgment.
    for point in (7, 11, 15):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            root = Path(tmp)
            shutil.copytree(seed, root, dirs_exist_ok=True)
            require(invoke(lib, root, intent, record, -point) is None, "lost reply setup")
            refuse(lib, root, flip(intent, -1), record)
            # Even a complete pending file must remain untouched in every state.
            for path, data in (("db/pending", full.tips[-1]), ("db/rxv.pending", catalog),
                               ("owner/rxv.pending", ack)):
                pending = root / path
                pending.write_bytes(data)
                refuse(lib, root, intent, record)
                pending.unlink()
                pending.symlink_to("missing")
                refuse(lib, root, intent, record)
                pending.unlink()
            # An unrelated valid catalog must never be treated as stale or rotated.
            alternate = root / ("db/rxv." + target)
            previous = alternate.read_bytes() if alternate.exists() else None
            alternate.write_bytes(expected(prior, 2, int(not stale))[0])
            refuse(lib, root, intent, record)
            alternate.unlink()
            # A missing slot is valid only when explicitly never provisioned and owner is old.
            if stale or point == 15:
                refuse(lib, root, intent, record)
            # Restore test evidence before removing the retained prior slot.
            if previous is not None:
                alternate.write_bytes(previous)
            (root / ("db/rxv." + kept)).unlink()
            refuse(lib, root, intent, record)


def main():
    """Run disposable offline publication and recovery cases."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--worker", nargs=5)
    parser.add_argument("--tiny", type=Path)
    args = parser.parse_args()
    # Workers have exactly one intent and no host replay history.
    if args.worker:
        image, root, intent, record, stop = args.worker
        invoke(bind(c.CDLL(image)), Path(root), bytes.fromhex(intent), bytes.fromhex(record), int(stop))
        raise RuntimeError("missed exit")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        lib = bind(build(folder, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        # Both legitimate inactive states receive the full matrix.
        for stale in (False, True):
            with tempfile.TemporaryDirectory(dir=folder) as base:
                seed = Path(base)
                inputs = provision(lib, seed, stale)
                controls(lib, folder, seed, inputs, stale)
                mixed(lib, folder, seed, inputs, stale)
                boundaries(lib, folder, seed, inputs, stale)
                finish(lib, seed, inputs, stale)
        # Compare an actual accepted signed checkpoint to the independent byte oracle.
        if args.tiny:
            with tempfile.TemporaryDirectory(dir=folder) as base:
                seed = Path(base)
                finish(lib, seed, provision(lib, seed, True, args.tiny), True)
        print("verified native owner checkpoint", args.level, lib.rx_trial_size())


# Only the explicit offline driver launches cut workers.
if __name__ == "__main__":
    main()
