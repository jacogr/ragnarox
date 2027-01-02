# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check native custody against independent fork duties and frozen column data."""

import ctypes as c
from hashlib import sha256
import os
from pathlib import Path
import struct

from fixture_runner import build_library, workspace
from fork_archive import damage, journal, seal
from legacy import column
from prefix import le
from resident import Owner, bind, inventory, require
from restart import PROFILE, read_native_stopped

FULL = struct.pack("<IIIQQQQI", 341, 600, 16, 235000000, 23500000000, 47000000, 16450000000, 19200)
PARENT = bytes(31) + b"\x01"
LIMITS = 131072, 64, 131072
Cycle = c.CFUNCTYPE(c.c_bool, c.c_uint8)


def clock(second):
    """Advance the existing high water mark."""
    return b"T", seal(le(second)), True


def duty(data, second, obligations, replace=True):
    """Keep the original ordered fork names even after all audits close."""
    digest = data[:32]
    items = b"".join(origin + bytes([closed]) for origin, closed in obligations)
    return b"D" + digest, seal(digest + le(2419200 + second) + le(len(obligations)) + items), replace


def scripts(full, legacy):
    """Describe the exact successful writes between cold reopens."""
    profile = FULL if full else PROFILE
    catalog = seal(b"RXM1" + profile + le(1) + le(1) + le(0) + PARENT * 3 + bytes(1))
    data = column(full, False)
    left = (1022 if full else 5).to_bytes(32, "little")
    right = bytes(32)
    current = b"C" + data[:32], data, False
    single = duty(data, 100, [(PARENT, False)])
    split = [(PARENT, True), (left, False), (right, False)]
    one = [(PARENT, True), (left, True), (right, False)]
    done = [(PARENT, True), (left, True), (right, True)]
    # Restore the old duty pair before adding the rotated assignment.
    if legacy:
        old = column(full, True)
        initial = [(b"C" + old[:32], old, False), duty(old, 101, split, False),
                   (b"M", catalog, False), (b"T", seal(le(101)), False)]
        return [[initial], [[clock(102)], [current, duty(data, 102, [(left, False)])]],
                [[duty(old, 101, one)], [clock(2419301)], [duty(old, 101, done)]],
                [[clock(2419302)]]]
    return [[], [[(b"M", catalog, True), (b"T", seal(le(0)), False)], [clock(75)], [clock(76)]],
            [[clock(100), current, single], [clock(101), single], [duty(data, 101, split)],
             [duty(data, 101, one)]],
            [[clock(2419300)]], [[clock(2419301)]], [[duty(data, 101, done)]],
            [[clock(2419302), duty(data, 101, done)], [clock(2419303)]]]


def run(lib, root, full, legacy):
    """Use one stationary probe with fresh leases and independently computed pins."""
    root.mkdir()
    store_id = os.urandom(32) + PARENT + sha256(FULL if full else PROFILE).digest() + bytes(1)
    phases = scripts(full, legacy)
    txs = phases.pop(0)
    head, rows, log = journal(store_id, txs)
    # The old RXC1 rows first enter storage through an independent physical encoding.
    if legacy:
        db = root / "db"
        db.mkdir()
        (db / "lock").touch()
        (db / "log").write_bytes(log)
        (db / "tip").write_bytes(head)
        require(read_native_stopped(root, store_id=store_id, trusted_tip=head) == rows, "RXC1 rows")
    owner = Owner(lib, root)
    owner.open(head, create=not legacy, identity=store_id, limits=LIMITS)
    errors = []
    faults = []
    active = txs
    snapshot = None

    def close(mode, writes):
        """Check the live fence, then compare the exact result under stopped locks."""
        active.extend(writes)
        receipt, records, physical = journal(store_id, active)
        live = journal(store_id, active[:-1])[0] if mode == 1 else receipt
        require(lib.state(owner.p, live, sum(map(len, active)), len(writes), mode == 1),
                (full, legacy, "state", len(active), mode))
        owner.close()
        require(read_native_stopped(owner.root, store_id=store_id, trusted_tip=receipt) == records, "rows")
        require((owner.root / "db/log").read_bytes() == physical, "custody bytes")

    @Cycle
    def cycle(mode):
        """Change leases only after matching the preceding committed prefix."""
        nonlocal active, snapshot
        # A failed receipt or reopen must stop the native callback immediately.
        try:
            # The pinned reader never installs a test publisher.
            if mode == 11:
                owner.close()
                require(snapshot == inventory(root), "inspection changed evidence")
                owner.open(journal(store_id, active)[0], identity=store_id, limits=LIMITS)
                return True
            # There are no permitted writes during damage tests.
            writes = phases.pop(0) if phases else []
            close(mode, writes)
            # Switch to an independent read-only lease at the exact confirmed tip.
            if mode == 10:
                snapshot = inventory(root)
                owner.open(journal(store_id, active)[0], identity=store_id, inspect=True,
                           limits=(*LIMITS[:2], 0))
                return True
            # Exercise each missing or malformed half in its own private store.
            if mode >= 2:
                require(not phases and not legacy and active is txs, "damage order")
                faults.append(mode)
                key = (b"T" if mode in (6, 8) else b"M")
                # Column and duty names include the exact assignment digest.
                if mode < 6:
                    key = (b"C" if mode in (2, 4) else b"D") + column(full, False)[:32]
                owner.root = root.parent / f"{root.name}-{mode}"
                active = damage(owner.root, store_id, txs, key, None if mode in (2, 3, 6, 7) else bytes(1))
            # Reopen the original after a cold transition or a negative control.
            else:
                owner.root = root
                active = txs
            owner.open(journal(store_id, active)[0], identity=store_id, limits=LIMITS)
            return True
        # Propagate host failures after the foreign call returns.
        except BaseException as error:
            errors.append(error)
            return False

    fn = lib.rx_legacy if legacy else lib.rx_custody
    fn.argtypes = [c.c_void_p, Cycle, c.c_bool]
    fn.restype = c.c_bool
    ok = fn(owner.p, cycle, full)
    # Prefer the exact failed handoff over a generic fixture error.
    if errors:
        raise errors[0]
    require(ok and active is txs, (full, legacy, "fixture", len(txs)))
    require(faults == ([] if legacy else list(range(2, 10))), "damage cases")
    require(len(phases) == int(legacy), "checkpoints")
    close(0, phases.pop() if legacy else [[clock(2**63 - 1)], [clock(2**63)]])


def exercise(level="-O3"):
    """Build the public column fixture and exercise each geometry in isolation."""
    with workspace() as tmp:
        out = Path(tmp)
        lib = bind(build_library(out, Path(__file__).with_name("custody.xlls"),
                                 ["-I", "rx-assurance-tests=tests/assurance"], level=level))
        # Both shard schedules have independent frozen Tiny and Full records.
        for full in (False, True):
            # Each old assignment must coexist with its rotated counterpart.
            for legacy in (False, True):
                run(lib, out / f"case-{full}-{legacy}", full, legacy)
                print(level, "full" if full else "tiny", "legacy" if legacy else "current", "custody passed")


# Keep this test independently runnable without the aggregate driver.
if __name__ == "__main__":
    exercise()
