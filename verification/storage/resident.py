#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline resident ownership and physical capacity, using synthetic Tiny row sizes."""

from contextlib import contextmanager
import ctypes as c
import fcntl
from hashlib import blake2b
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "verification/trie"))
from verify import build_library


def require(ok, label):
    """Retain every check under optimized Python."""
    # Do not silently continue after unexpected success either.
    if not ok:
        raise ValueError(label)


def digest(data):
    """Match the native 32-byte local commitment."""
    return blake2b(data, digest_size=32).digest()


def le(n):
    """Encode an unsigned journal length."""
    return n.to_bytes(8, "little")


IDENTITY = digest(b"instance") + digest(b"genesis") + digest(b"profile") + bytes(1)


def tip(number, end, prior, payload):
    """Construct exact RXT1 independently of the files and adapter."""
    header = b"RXT1" + IDENTITY + le(number) + le(end) + prior + digest(payload)
    return header + digest(header)


ZERO = tip(0, 0, bytes(32), b"")
SMALL = [(b"a", b"first", False), (b"b", b"second", False)]


def encode(rows):
    """Charge all operations, including every superseded value."""
    return b"".join(bytes([replace]) + le(len(k)) + k + le(len(v)) + v for k, v, replace in rows)


def workload():
    """Size the selected Tiny buffers. The bytes are deliberately not signed records."""
    # Include genesis time and all 64 possible child imports.
    for i in range(65):
        key = digest(le(i))
        rows = [(b"T", bytes(40), False)] if not i else []
        rows.extend([(b"B"+key, bytes(65536), False), (b"H"+key, bytes(2262 if i else 512), False),
                     (b"I"+le(i), bytes(73), False), (b"M", bytes([i])*205, True)])
        yield rows
        # Both bindings are separate transactions following genesis.
        if not i:
            yield [(b"RXN1", bytes(32), False)]
            yield [(b"RXD1", bytes(32), False)]
    yield [(b"F", bytes(117), False), (b"RXGJ"+le(1), bytes(4096), False),
           (b"RXGF", bytes(76), False), (b"M", b"p"*205, True)]
    prefix = b"L"+le(0)+le(1)
    # Six voters, two phases and up to two differing statements per slot.
    for i in range(24):
        rank = (i//2).to_bytes(2, "little") + bytes([i%2])
        yield [(prefix+rank, bytes(2318), False), (prefix, bytes([i])*93, bool(i)),
               (b"M", bytes([i])*205, True)]
    yield from reservation_pairs()


def reservation_pairs():
    """Opaque proposal and vote mutations with their actual key and value widths."""
    yield [(b"P"+bytes(36), bytes(177), False)]
    yield [(b"P"+bytes(36), bytes(131072), True)]
    # Finish with a multirow replacement to expose one-short partial publication.
    yield [(b"G"+bytes(49), bytes(182), False), (b"W"+bytes(32), bytes(91), True)]
    yield [(b"G"+bytes(49), b"s"*246, True), (b"W"+bytes(32), b"w"*91, True)]


def bind(lib):
    """Bind the host checks to the exact native storage layouts."""
    ptr, size, flag = c.c_void_p, c.c_uint64, c.c_bool
    lib.rx_resident_sizes.argtypes = [ptr]
    lib.rx_resident_sizes.restype = None
    signatures = dict(inspect=[ptr, ptr, c.c_int, ptr, ptr, ptr, size, ptr, size, ptr, size],
                      fault=[ptr, flag], free=[ptr, ptr],
                      open=[ptr, ptr, c.c_int, flag, ptr, ptr, ptr, size, ptr, size, ptr, size, flag],
                      begin=[ptr, flag], put=[ptr, ptr, size, ptr, size, flag], get=[ptr, ptr, size, ptr, size, ptr],
                      finish=[ptr, flag], state=[ptr, ptr, size, size, flag], stale=[ptr], close=[ptr, flag])
    # Each call returns an explicit acceptance or failure.
    for name, args in signatures.items():
        fn = getattr(lib, "rx_resident_"+name)
        fn.argtypes, fn.restype = args, flag
        setattr(lib, name, fn)
    return lib


def inventory(root):
    """Record exact membership, identities and contents without following links."""
    result = {}
    # Rejected admission must leave every piece of evidence unchanged.
    for path in (root, *root.rglob("*")):
        s = path.lstat()
        data = None
        # Hash only actual files, including hard link aliases.
        if stat.S_ISREG(s.st_mode):
            data = digest(path.read_bytes())
        # Preserve a dangling pending name as evidence.
        elif stat.S_ISLNK(s.st_mode):
            data = os.readlink(path)
        result[str(path.relative_to(root))] = (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, data)
    return result


@contextmanager
def unchanged(root):
    """Compare before and after each negative attempt."""
    prior = inventory(root)
    yield
    require(inventory(root) == prior, "evidence changed")


class Owner:
    """Keep retired leases alive while reusing the owner with independent buffers."""

    def __init__(self, lib, root):
        """Allocate one stationary owner for all opens on this fixture."""
        self.lib, self.root = lib, root
        sizes = (c.c_uint64 * 3)()
        lib.rx_resident_sizes(sizes)
        self.p = c.create_string_buffer(sizes[0])
        self.lease_size, self.row_size = sizes[1:]
        self.leases = []

    def open(self, head=ZERO, *, create=False, limits=(4096, 8, 1024), identity=IDENTITY,
             fault=False, reject=False, reuse=False, inspect=False):
        """Close the borrowed parent immediately to check descriptor independence."""
        ok = self.try_open(head, create=create, limits=limits, identity=identity, fault=fault, reuse=reuse, inspect=inspect)
        require(ok != reject, ("open", create, limits, reject))

    def try_open(self, head, *, limits, identity, create=False, fault=False, reuse=False, inspect=False):
        """Return the actual admission decision when competing for ownership."""
        n, count, m = limits
        lease = self.leases[-1] if reuse else c.create_string_buffer(self.lease_size)
        self.leases.append(lease)
        log, rows, stage = map(c.create_string_buffer, (n, count*self.row_size, m))
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        # Admission borrows the parent only for the call.
        try:
            args = identity, head, log, n, rows, count, stage, m
            # Inspection cannot create members or install a publisher.
            if inspect:
                require(not create and not fault, "inspection options")
                ok = self.lib.inspect(self.p, lease, fd, *args)
            # The original writable probe owns publication fault controls.
            else:
                ok = self.lib.open(self.p, lease, fd, create, *args, fault)
        # The owner must use its own open file description.
        finally:
            os.close(fd)
        # Never replace active storage on an unsuccessful second open.
        if ok:
            self.buffers = log, rows, stage
        return ok

    def close(self, fault=False):
        """Check terminal cleanup before retiring all scratch storage."""
        require(self.lib.close(self.p, fault), "terminal close")
        del self.buffers

    def put(self, rows, fail=False, stale=False):
        """Attempt one physical transaction with the supplied operation order."""
        staged, committed = self.attempt(rows, stale)
        require(committed != fail, "finish")
        return staged

    def attempt(self, rows, stale=False):
        """Return the actual publication outcome without assuming a fault location."""
        require(self.lib.begin(self.p, True), "begin")
        # A stale finish must not affect a replacement's active writer.
        if stale:
            require(self.lib.stale(self.p), "stale handle")
        staged = 0
        # Stop on the first failure and exercise commit rejection on poison.
        for key, value, replace in rows:
            # Only the last operation may run out of space in the short cases.
            if not self.lib.put(self.p, key, len(key), value, len(value), replace):
                break
            staged += 1
        return staged, self.lib.finish(self.p, True)

    def verify(self, visible):
        """Read back all surviving distinct keys, including final replacements."""
        require(self.lib.begin(self.p, False), "reader")
        # Reconstruct each value using a distinct host-owned destination.
        for k, v in visible.items():
            require(self.lib.get(self.p, k, len(k), v, len(v), c.create_string_buffer(len(v))), "readback")
        require(self.lib.finish(self.p, True), "read finish")


def capacity(lib, root):
    """Build the accepted prefix once and challenge its last two-row transaction."""
    rows = list(workload())
    sizes = [len(encode(tx)) for tx in rows]
    total = sum(sizes)+213*len(rows), sum(map(len, rows)), sum(sizes)
    require((len(rows), *total) == (96, 4654863, 345, 4634415), "Tiny dimensions")
    # Recreate full cumulative staging pressure for each independent deficiency.
    for short in (0, 1, 2, None):
        limits = tuple(n-int(j == short) for j, n in enumerate(total))
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            owner = Owner(lib, Path(tmp))
            owner.open(create=True, limits=limits)
            head, log, visible = ZERO, bytearray(), {}
            # Carry all pinned records across every earlier publication.
            for i, tx in enumerate(rows, 1):
                payload = encode(tx)
                # The last transaction must not publish even its first operation.
                if i == len(rows) and short is not None:
                    with unchanged(owner.root):
                        staged = owner.put(tx, fail=True)
                    require(staged == (2 if short == 0 else 1), "failure position")
                    require(lib.state(owner.p, head, 345 if short == 0 else 343, 95, short == 0), "capacity fence")
                    break
                require(owner.put(tx) == len(tx), "write")
                head = tip(i, len(log)+213+len(payload), head[-32:], payload)
                log.extend(head+payload)
                visible.update((k, v) for k, v, _ in tx)
            owner.close()
            db = owner.root / "db"
            require((db / "log").read_bytes() == log and (db / "tip").read_bytes() == head, "physical prefix")
            # Refuse undersized replay and then prove exact-fit recovery.
            with unchanged(owner.root):
                n = 345 if short is None else 343
                owner.open(head, limits=(len(log)-1, n, 0), reject=True)
                owner.open(head, limits=(len(log), n-1, 0), reject=True)
                owner.open(head, limits=(len(log), n, 0))
                owner.verify(visible)
                owner.close()
            require(len(visible) == 230, "distinct workload keys")
            # A larger fresh allocation can append without losing earlier rows.
            owner.open(head, limits=(len(log)+213+len(encode(SMALL)), n+2, len(encode(SMALL))))
            require(owner.put(SMALL, stale=True) == 2, "growth")
            owner.close()
            visible.update({b"a": b"first", b"b": b"second"})
            next_head = tip(int.from_bytes(head[101:109], "little")+1, len(log)+213+len(encode(SMALL)), head[-32:], encode(SMALL))
            owner.open(next_head, limits=(len(log)+213+len(encode(SMALL)), n+2, 0))
            owner.verify(visible)
            owner.close()
    print("verified synthetic Tiny capacity", len(rows), total)


def replacements(lib, root):
    """Keep the live map byte-identical while exhausting physical capacity."""
    owner = Owner(lib, root)
    owner.open(create=True, limits=(15296, 64, 1664))
    change = [(b"x", b"constant", True)]
    payload = encode(change)
    head, log = ZERO, bytearray()
    # Each replacement commits in its own generation, even with no logical change.
    for i in range(1, 65):
        require(owner.put(change) == 1, "same-key publication")
        head = tip(i, i*239, head[-32:], payload)
        log.extend(head+payload)
        require(lib.state(owner.p, head, i, i, False), "physical row count")
        # Save a valid stale tip for the very same map.
        if i == 1:
            first = head
    with unchanged(root):
        require(owner.put(change, fail=True) == 0, "one live key exhausted capacity")
        require(lib.state(owner.p, head, 64, 64, False), "replacement rollback")
    owner.close()
    require((root / "db/log").read_bytes() == log and len(log) == 15296, "replacement log")
    with unchanged(root):
        owner.open(first, limits=(15296, 64, 0), reject=True)
        owner.open(head, limits=(15296, 63, 0), reject=True)
        owner.open(head, limits=(15295, 64, 0), reject=True)
        owner.open(head, limits=(15296, 64, 0))
        owner.verify({b"x": b"constant"})
        owner.close()
    print("verified 64 transactions on one unchanged live key")


def lifecycle(lib, root):
    """Separate exclusive creation, authenticated reopening and terminal cleanup."""
    owner = Owner(lib, root)
    other = Owner(lib, root)
    db = root / "db"
    payload = encode(SMALL)
    head = tip(1, 213+len(payload), ZERO[-32:], payload)
    with unchanged(root):
        owner.open(reject=True)
        owner.open(head, create=True, reject=True)
        owner.open(create=True, identity=IDENTITY[:-1]+b"\x01", reject=True)
    (root / "legacy.sqlite").touch()
    with unchanged(root):
        owner.open(create=True, reject=True)
    (root / "legacy.sqlite").unlink()
    owner.open(create=True)
    with unchanged(root):
        other.open(reject=True)
        owner.open(reject=True)
        # A fresh process with no inherited handles must lose the outer race.
        subprocess.run([sys.executable, "-B", __file__, lib._name, root], check=True, close_fds=True)
    require(owner.put(SMALL) == 2, "initial publication")
    require(lib.state(owner.p, head, 2, 1, False), "publisher state")
    owner.close()
    with unchanged(root):
        owner.open(head, create=True, reject=True)
        owner.open(reject=True)
        owner.open(head, identity=bytes(97), reject=True)
        owner.open(head[:-1]+bytes([head[-1]^1]), reject=True)
        # A competing native gate must still exclude a first outer admission.
        with (db / "lock").open("rb") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            owner.open(head, reject=True)
    owner.open(head)
    owner.close()
    owner.open(head, reuse=True, reject=True)
    owner.open(head, fault=True)
    with unchanged(root):
        require(owner.put([(b"a", b"unpublished", True)], fail=True, stale=True) == 1, "failed callback")
        require(lib.state(owner.p, head, 3, 1, True), "publisher fence")
        require(not lib.begin(owner.p, False), "reentered fenced owner")
        owner.close()
    owner.open(head)
    owner.verify({b"a": b"first", b"b": b"second"})
    owner.close(fault=True)
    with unchanged(root):
        owner.open(head, reject=True)
        other.open(head)
        other.close()
    return head


def evidence(lib, root, head):
    """Never adopt, truncate or unlink ambiguous publication evidence."""
    db = root / "db"
    log, lock, pending = db / "log", db / "lock", db / "pending"
    original = log.read_bytes()
    # Test admission and pre-publication independently on the same defects.
    for warm in (False, True):
        # Restore each trusted fixture only after comparing the rejected state.
        for kind in ("tail", "pending", "dangling", "alias", "extra", "gate", "bad-tip"):
            owner = Owner(lib, root)
            # Inject the defect after admission to challenge the publisher guard.
            if warm:
                owner.open(head)
            backup = root.parent / "backup"
            target = db / "tip"
            prior = target.read_bytes()
            # A trailing byte would otherwise be truncated by a later commit.
            if kind == "tail":
                log.write_bytes(original+b"x")
            # Pending files must never be treated as disposable scratch.
            elif kind == "pending":
                pending.write_bytes(prior)
            # Following this link would falsely indicate absence.
            elif kind == "dangling":
                pending.symlink_to("absent")
            # Extra hard links outside the inventory still invalidate ownership.
            elif kind == "alias":
                os.link(log, backup)
            # Mixed formats cannot select the native owner.
            elif kind == "extra":
                (db / "legacy").touch()
            # A substituted empty file is detectable against a held gate.
            elif kind == "gate":
                lock.rename(backup)
                # Cold admission has no original inode to compare to.
                if warm:
                    lock.touch()
            # Damage to the current tip must prevent all publication.
            else:
                target.write_bytes(prior[:-1])
            with unchanged(root):
                # Any mismatch during commit leaves a terminal writer fence.
                if warm:
                    require(owner.put([(b"a", b"new", True)], fail=True) == 1, kind)
                    require(lib.state(owner.p, head, 3, 0, True), kind)
                    owner.close()
                # Cold refusal cannot alter any name, contents or identity.
                else:
                    owner.open(head, reject=True)
            # Restore only the disposable evidence changed by this control.
            if kind == "tail":
                log.write_bytes(original)
            # Remove the link itself even if its target does not exist.
            elif kind in ("pending", "dangling"):
                pending.unlink()
            # Drop the deliberately added external alias.
            elif kind == "alias":
                backup.unlink()
            # Return to the exact member inventory.
            elif kind == "extra":
                (db / "legacy").unlink()
            # Restore the original gate after releasing the prior descriptor.
            elif kind == "gate":
                backup.replace(lock)
            # Restore the original tip without replacement.
            else:
                target.write_bytes(prior)
    # Exact tip bytes alone cannot authenticate a modified committed payload.
    log.write_bytes(original[:-1]+bytes([original[-1]^1]))
    with unchanged(root):
        Owner(lib, root).open(head, reject=True)
    log.write_bytes(original)
    final = Owner(lib, root)
    final.open(head)
    final.close()


def inspection(lib, root):
    """Use independent pins to distinguish coherent equal-sized forks."""
    owner = Owner(lib, root)
    payload = encode(SMALL)
    length = 213 + len(payload)
    head = tip(1, length, ZERO[-32:], payload)
    limits = length, len(SMALL), 0
    owner.open(create=True)
    owner.put(SMALL)
    owner.close()
    with unchanged(root):
        # Pin the complete ID, exact tip and sufficient physical scratch.
        for pin, identity, space in ((ZERO, IDENTITY, limits), (head, bytes(97), limits),
                                     (head, IDENTITY, (length - 1, 2, 0)),
                                     (head, IDENTITY, (length, 1, 0)),
                                     (head, IDENTITY, (length, 2, 1))):
            owner.open(pin, identity=identity, limits=space, inspect=True, reject=True)
        owner.open(head, limits=limits, inspect=True)
        require(not lib.begin(owner.p, True) and lib.begin(owner.p, False), "read only")
        require(not lib.put(owner.p, b"a", 1, b"x", 1, True), "direct write")
        require(not lib.finish(owner.p, True), "poison")
        owner.verify({k: v for k, v, _ in SMALL})
        owner.close()
        owner.open(head, limits=limits, inspect=True, reuse=True, reject=True)
        owner.open(head, limits=limits, inspect=True)
        require(lib.begin(owner.p, False) and lib.stale(owner.p), "stale inspection")
        require(lib.finish(owner.p, True), "active read")
        owner.close(fault=True)
    other = encode([(b"a", b"other", False), SMALL[1]])
    fork = tip(1, length, ZERO[-32:], other)
    require(fork != head and len(other) == len(payload), "same-length fork")
    (root / "db/log").write_bytes(fork + other)
    (root / "db/tip").write_bytes(fork)
    with unchanged(root):
        fresh = Owner(lib, root)
        fresh.open(head, limits=limits, inspect=True, reject=True)
        fresh.open(fork, limits=limits, inspect=True)
        fresh.verify({b"a": b"other"})
        fresh.close()
    print("verified pinned read-only inspection and same-length fork refusal")


def main():
    """Run one native-only optimized fixture panel or the independent lock probe."""
    # The child has a separate owner and open file description.
    if len(sys.argv) == 3:
        Owner(bind(c.CDLL(sys.argv[1])), Path(sys.argv[2])).open(reject=True)
        return
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        folder = Path(tmp)
        lib = bind(build_library(folder, Path(__file__).with_suffix(".xlls"), [], level="-O3"))
        root = folder / "fixture"
        root.mkdir()
        head = lifecycle(lib, root)
        evidence(lib, root, head)
        print("verified resident lifecycle and evidence")
        capacity(lib, folder)
        fixed = folder / "fixed"
        fixed.mkdir()
        replacements(lib, fixed)
        pinned = folder / "pinned"
        pinned.mkdir()
        inspection(lib, pinned)


# Never open stores on import.
if __name__ == "__main__":
    main()
