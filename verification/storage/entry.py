#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline RXD1 inspection and first writer under continuous native locks."""

import ctypes as c
import fcntl
import os
from pathlib import Path
import tempfile

from credit import cost, expected
from resident import ROOT, ZERO, Owner, bind, build_library, digest, inventory, le, require, unchanged

CHECK = c.CFUNCTYPE(c.c_bool, c.c_uint8)
CLOCK = le(12345)
LAYOUT = bytes(2428) + CLOCK
SEED = [(b"M", b"fixed", False), (b"x", b"a" * 2048, False), (b"x", b"latest", True)]
INSERT = [(b"RXD1", digest(CLOCK), False)]


def library(folder):
    """Use only the native offline bridge."""
    lib = bind(build_library(folder, Path(__file__).with_suffix(".xlls"), [], level="-O3"))
    ptr = c.c_void_p
    lib.rx_entry.argtypes = [ptr, ptr, ptr]
    lib.rx_handoff.argtypes = [ptr, ptr, ptr, ptr, c.c_uint64, c.c_uint8, ptr, CHECK]
    lib.rx_entry.restype = lib.rx_handoff.restype = c.c_bool
    return lib


def locked(root):
    """Prove the two independent file descriptions still exclude competitors."""
    # The outer directory and stable gate have separate locks.
    for path in (root, root / "db/lock"):
        fd = os.open(path, os.O_RDONLY)
        # A second open description must lose each lock race.
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise AssertionError(("unlocked", path))
        # Nonblocking contention is the only expected failure.
        except BlockingIOError:
            pass
        # Release the probe descriptor even on unexpected acquisition.
        finally:
            os.close(fd)


def disturb(root, case):
    """Alter disposable evidence at the exact boundary between reader and writer."""
    db = root / "db"
    log = db / "log"
    # Both altered payloads leave the tip, inode and total size unchanged.
    if case in ("shadow", "last"):
        data = bytearray(log.read_bytes())
        at = data.index(b"a" * 2048) + 1024 if case == "shadow" else len(data) - 1
        data[at] ^= 1
        log.write_bytes(data)
    # The log and gate must retain their held inodes. The replaceable tip
    # is checked by name and accepts an identical valid replacement.
    elif case in ("log", "lock", "tip"):
        path = db / case
        replacement = root.parent / "replacement"
        replacement.write_bytes(path.read_bytes())
        replacement.replace(path)
    # A substituted directory cannot reuse the original child descriptors.
    elif case == "db":
        db.rename(root.parent / "detached")
        db.mkdir()
    # Never discard uncommitted evidence.
    elif case == "tail":
        log.write_bytes(log.read_bytes() + b"x")
    # A pending publication always requires separate recovery.
    elif case == "pending":
        (db / "pending").touch()
    # An equal-size, changed header cannot stand in for the exact controller pin.
    elif case == "changed":
        (db / "tip").write_bytes(bytes(213))


def run(lib, root, case):
    """Use a separate seeded physical archive and independent pins for every attempt."""
    root.mkdir()
    owner = Owner(lib, root)
    batches = [SEED]
    # A cold retry has an exact binding and no spare capacity.
    if case == "match":
        batches.append(INSERT)
    # A different clock suffix cannot replace the existing immutable binding.
    if case == "conflict":
        batches.append([(b"RXD1", bytes(32), False)])
    owner.open(create=True, limits=(4096, 8, 4096))
    require(lib.rx_entry(owner.p, owner.leases[-1], ZERO), "empty prefix")
    # Seed without borrowing the eventual entry lease.
    for batch in batches:
        require(owner.put(batch) == len(batch), "seed")
    owner.close()
    retired = owner.leases[-1]
    head, log = expected(batches)
    require(len(log) > 2048 and len(log) % 1024, "partial chunk")
    with unchanged(root):
        owner.open(head, identity=bytes(97), reject=True)
    # The same catalog can have a later T-only publication.
    if case == "stale":
        owner.open(head)
        require(owner.put([(b"T", b"t" * 40, False)]) == 1, "T-only")
        owner.close()
        with unchanged(root):
            owner.open(head, reject=True)
        return
    need = [] if len(batches) > 1 else [INSERT]
    size, rows, _ = cost(*batches, *need)
    limits = (size - int(case == "extent"), rows - int(case == "rows"),
              (53 if need else 0) - int(case == "stage"))
    owner.open(head, limits=limits)
    lease = owner.leases[-1]
    require(not lib.rx_entry(owner.p, lease, ZERO), "stale controller")
    require(not lib.rx_entry(owner.p, retired, head), "retired lease")
    require(lib.begin(owner.p, False), "reader")
    require(not lib.rx_entry(owner.p, lease, head), "active lease")
    require(lib.finish(owner.p, True), "reader end")
    prior = inventory(root)
    errors, checkpoints = [], []

    @CHECK
    def check(after):
        """Keep Python exceptions on this side of the foreign call."""
        nonlocal prior
        # Check both locks before and after the writer runs.
        try:
            locked(root)
            checkpoints.append(after)
            # Disturb evidence only after the inspection reader has been retired.
            if not after:
                require(prior == inventory(root), "inspection changed evidence")
                disturb(root, case)
                prior = inventory(root)
            return True
        # Propagate the original exception after the native call returns.
        except BaseException as error:
            errors.append(error)
            return False

    fault = {"begin": 1, "read": 2, "finish": 4}.get(case, 0)
    # Distinguish a known refusal from an uncertain durable completion.
    if case in ("reject", "lost"):
        require(lib.fault(owner.p, case == "lost"), "fault")
    counts = (c.c_uint64 * 10)()
    ok = lib.rx_handoff(owner.p, lease, head, LAYOUT, len(LAYOUT), fault, counts, check)
    # Report the precise failing lock or inventory check.
    if errors:
        raise errors[0]
    success = case in ("fit", "match", "tip")
    wrote = case in ("fit", "tip", "lost")
    apply = success or case in ("reject", "lost")
    inspected = not fault and case != "conflict"
    require(ok == success and checkpoints == ([0, 1] if success else [0] if inspected else []), case)
    require(list(counts[:5]) == [1, 0, int(fault != 1), 0, int(fault != 1)], "reader trace")
    require(list(counts[5:]) == ([0, 1, 1, int(case != "match"), 1] if apply else [0]*5), "writer trace")
    # A fenced attempt and an appended session both cease to be entry owners.
    if wrote or case == "reject":
        next_head = expected(batches + [INSERT])[0] if success else head
        require(not lib.rx_entry(owner.p, lease, next_head), "entry reused")
    owner.close()
    # Every prepublication refusal preserves even damaged evidence.
    if not wrote:
        require(inventory(root) == prior, ("changed", case))
    # Read the durable result independently after both success and lost reply.
    if apply:
        final = batches + ([INSERT] if wrote else [])
        receipt, physical = expected(final)
        require((root / "db/log").read_bytes() == physical, "log")
        require((root / "db/tip").read_bytes() == receipt, "tip")
        owner.open(receipt, limits=(4096, 8, 0), inspect=True)
        require(not lib.rx_entry(owner.p, owner.leases[-1], receipt), "read-only entry")
        owner.verify({k: v for tx in final for k, v, _ in tx})
        owner.close()


def exercise():
    """Run all controls in disposable roots under the assigned build directory."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        folder = Path(directory)
        lib = library(folder)
        cases = "fit match conflict extent rows stage stale shadow last log lock db tip tail pending changed"
        cases += " begin read finish reject lost"
        # Separate archives prevent one refusal from masking a subsequent check.
        for case in cases.split():
            run(lib, folder / case, case)
        print("verified native entry handoff", len(cases.split()), "cases")


# Run independently of all signing and node drivers.
if __name__ == "__main__":
    exercise()
