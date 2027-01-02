#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Interrupt native RXV1 and owner publication on a stopped private store."""

import argparse
from collections import defaultdict
from contextlib import contextmanager, nullcontext
import ctypes as c
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from growth import capture, combine, receipt
from incremental import BUILD, FULL, PROFILE, PathBuffer, digest, native_bridge, opened, plan, require
from incremental_faults import fixture, check
from prefix import History, flip


def bind(lib):
    """Match the process worker and the parent to the same native probe."""
    ptr, size, flag = c.c_void_p, c.c_uint64, c.c_bool
    lib.rx_run_size.restype = lib.rx_prefix_size.restype = size
    lib.rx_receipt.argtypes = [ptr, ptr, flag, ptr]
    lib.rx_receipt.restype = None
    lib.rx_pair_lock.argtypes = [ptr, c.c_int]
    lib.rx_pair_release.argtypes = [ptr]
    lib.rx_pair.argtypes = [ptr, ptr, ptr, c.c_int, ptr, ptr, ptr, flag, flag, c.c_int,
                            ptr, size, ptr, ptr, size, ptr, size, ptr]
    lib.rx_pair_lock.restype = lib.rx_pair_release.restype = lib.rx_pair.restype = flag
    return lib


def expected(h, count, slot):
    """Derive both files from accepted fixture bytes before reading the store."""
    catalog = b"RXV1" + h.tips[count] + b"".join(h.rows[:count])
    raw = b"RXO1" + bytes([slot]) + h.tips[count] + digest(catalog)
    return catalog, raw + digest(raw)


@contextmanager
def directory(path):
    """Borrow one private, non-symlink directory until the operation ends."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    # Keep the owner outside the untrusted journal directory.
    try:
        yield fd
    # Release the host descriptor even on rejected admission.
    finally:
        os.close(fd)


@contextmanager
def locked(lib, root):
    """Use a fresh native journal lock and file descriptor after each worker."""
    run = c.create_string_buffer(lib.rx_run_size())
    with directory(root) as parent:
        require(lib.rx_pair_lock(run, parent), "journal lock")
        # A failed publication has no reusable session.
        try:
            yield run
        # Always check the close result before another attempt.
        finally:
            require(lib.rx_pair_release(run), "journal release")


@contextmanager
def attempt(lib, root, inputs, ack, *, writer=None, stop=0, publish=False, bootstrap=False, refuse=False):
    """Present exact owner inputs and keep the selected catalog pinned for reads."""
    identity, selected, history, capacity = inputs
    require(len(identity) == 97 and len(selected) == 213 and len(ack) == 282, "owner ABI")
    size = 217 + 177 * (len(history) // 169)
    pin = c.create_string_buffer(lib.rx_prefix_size())
    reader = c.create_string_buffer(lib.rx_run_size())
    cache, out = c.create_string_buffer(size), c.create_string_buffer(size)
    scratch, result = c.create_string_buffer(capacity), c.create_string_buffer(282)
    session = locked(lib, root) if writer is None else nullcontext(writer)
    with session as run, directory(root / "owner") as owner:
        ok = lib.rx_pair(run, reader, pin, owner, identity, selected, ack, bootstrap, publish, stop,
                         history, len(history), cache, scratch, capacity, out, size, result)
        # A rejected receipt must never give the caller a readable store.
        if refuse:
            require(not ok and not any(bytes(reader)) and not any(bytes(result)), "unexpected admission")
            yield None
            return
        require(ok, "pair refused")
        c.memset(scratch, 0x55, capacity)
        c.memset(cache, 0x55, size)
        yield reader, bytes(out), bytes(result)


def reject(lib, root, inputs, ack, **options):
    """Check refusal without suppressing unrelated driver failures."""
    with attempt(lib, root, inputs, ack, refuse=True, **options):
        pass


def crash(lib, root, inputs, ack, stop):
    """Require the worker to die at the exact requested native boundary."""
    identity, selected, history, capacity = inputs
    data = json.dumps([identity.hex(), selected.hex(), history.hex(), capacity, ack.hex()])
    cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root, str(stop)]
    require(subprocess.run(cmd, input=data, text=True).returncode == 77, ("missed cut", stop))


def worker(library, root, point):
    """Use a new process and new descriptors without consulting parent memory."""
    identity, selected, history, capacity, ack = json.load(sys.stdin)
    inputs = bytes.fromhex(identity), bytes.fromhex(selected), bytes.fromhex(history), capacity
    with attempt(bind(c.CDLL(library)), Path(root), inputs, bytes.fromhex(ack), publish=True, stop=int(point)):
        raise ValueError("publication did not interrupt")


def prepare(lib, h, records, cut, rotate=False):
    """Publish an acknowledged non-genesis pair, then advance only the journal."""
    root = h.directory
    (root / "owner").mkdir(mode=0o700)
    path = PathBuffer(lib, h.versions)
    old = expected(h, cut, 0)
    capacity = max(v.size for v in h.versions) + 49
    inputs = h.identity, h.tips[cut], b"".join(h.entries[:cut]), capacity
    with opened(lib, True, True, root, h.identity, h.versions, defaultdict(list),
                space=(len(records), len(h.log))) as writer:
        # Pause the exclusive writer at an actual interior transaction boundary.
        for i, record in enumerate(records):
            path.publish(writer, i, record)
            require(receipt(lib, writer) == h.tips[i + 1], "unexpected writer tip")
            # Provision only once, while both namespaces belong to this fresh fixture.
            if i + 1 == cut:
                with attempt(lib, root, inputs, bytes(282), writer=writer, publish=True,
                             bootstrap=True) as (_, catalog, owner):
                    require((catalog, owner) == old, "incorrect first receipt")
            # Exercise the reverse slot direction after an acknowledged intermediate advance.
            if rotate and i + 1 == cut + 1:
                middle = h.identity, h.tips[i + 1], b"".join(h.entries[:i + 1]), capacity
                with attempt(lib, root, middle, old[1], writer=writer, publish=True) as (_, catalog, owner):
                    old = expected(h, i + 1, 1)
                    require((catalog, owner) == old, "incorrect intermediate receipt")
    require((root / "db/log").read_bytes() == h.log, "different journal bytes")
    require((root / "owner/receipt").read_bytes() == old[1], "unacknowledged first pair")
    return h.identity, h.tips[-1], b"".join(h.entries), capacity


def exercise(lib, h, records, cut, verify, stops):
    """Reopen every version after a crash and retry the exact same request."""
    root = h.directory
    inputs = prepare(lib, h, records, cut)
    before, ack = expected(h, cut, 0)
    after, successor = expected(h, len(records), 1)
    # Each worker starts with an untouched copy of the same stopped history.
    for stop in stops:
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            case = Path(tmp)
            shutil.copytree(root / "db", case / "db")
            shutil.copytree(root / "owner", case / "owner")
            crash(lib, case, inputs, ack, stop)
            observed = successor if stop >= 7 else ack
            owner = case / "owner/receipt"
            prior, current = case / "db/rxv.a", case / "db/rxv.b"
            require(owner.read_bytes() == observed and prior.read_bytes() == before, "wrong visible owner")
            require(current.exists() == (stop >= 3), "wrong slot visibility")
            # Only a complete renamed catalog may appear in the inactive slot.
            if current.exists():
                require(current.read_bytes() == after, "partial catalog visible")
            with attempt(lib, case, inputs, ack) as (run, catalog, result):
                require((catalog, result) == (after, observed), "reopen advanced owner")
                verify(run)
            require(owner.read_bytes() == observed, "read-only promotion")
            snapshot = owner.stat().st_ino, current.stat().st_ino if current.exists() else None
            with attempt(lib, case, inputs, ack, publish=True) as (_, catalog, result):
                require((catalog, result) == (after, successor), "retry changed selection")
            # A lost acknowledgment must not trigger a second replacement.
            if stop >= 7:
                require(snapshot == (owner.stat().st_ino, current.stat().st_ino), "retry rewrote pair")
            require(owner.read_bytes() == successor and current.read_bytes() == after, "publication incomplete")
            with attempt(lib, case, inputs, successor) as (run, _, result):
                require(result == successor, "new owner refused")
                verify(run)
    return inputs


def reseal(data, offset):
    """Model a well-framed but incorrect receipt independently of its checksum."""
    body = flip(data[:-32], offset)
    return body + digest(body)


def controls(lib, root):
    """Separate selection, owner and cache failures on a fork with equal-root siblings."""
    versions, records, states = fixture()
    parents = [bytes(32)] + [versions[v.path[-2]].target[:32] for v in versions[1:]]
    h = History(root, versions, records, parents, PROFILE)
    path = PathBuffer(lib, versions)

    def verify(run):
        """Read both children and each competing lineage through the same pin."""
        # Alternate branches before reading genesis.
        for i in (4, 3, 2, 1, 0):
            check(path, run, i, states)

    inputs = exercise(lib, h, records, 3, verify, range(1, 9))
    before, ack = expected(h, 3, 0)
    after, successor = expected(h, 5, 1)
    prior, current = root / "db/rxv.a", root / "db/rxv.b"
    owner, log = root / "owner/receipt", root / "db/log"
    reject(lib, root, inputs, ack, bootstrap=True, publish=True)
    # A blocked staging name must fail without changing the acknowledged pair.
    for staging in (root / "db/rxv.pending", root / "owner/rxv.pending"):
        staging.mkdir()
        reject(lib, root, inputs, ack, publish=True)
        require(owner.read_bytes() == ack and prior.read_bytes() == before, "failed stage advanced owner")
        staging.rmdir()
    # A pending owner or complete inactive file cannot select a generation.
    current.write_bytes(after)
    (root / "owner/rxv.pending").write_bytes(successor)
    with attempt(lib, root, inputs, ack) as (run, _, result):
        require(result == ack, "pending receipt promoted")
        verify(run)
    owner.unlink()
    reject(lib, root, inputs, ack)
    reject(lib, root, inputs, ack, publish=True)
    # Refuse stale, foreign, truncated and rechecksummed mismatches.
    for bad in (b"", ack[:-1], ack + b"x", expected(h, 2, 0)[1], flip(ack, -1),
                reseal(successor, 4), reseal(successor, 9), reseal(successor, 106),
                reseal(successor, 218), expected(h, 4, 1)[1]):
        owner.write_bytes(bad)
        reject(lib, root, inputs, ack, publish=True)
        require(owner.read_bytes() == bad, "damaged owner replaced")
    owner.write_bytes(ack)
    reject(lib, root, inputs, successor)
    identity, selected, history, capacity = inputs
    reject(lib, root, (flip(identity, 0), selected, history, capacity), ack)
    reject(lib, root, (identity, h.tips[4], history, capacity), ack)
    reject(lib, root, inputs, reseal(ack, 9))
    # A present wrong slot cannot turn into fallback even with a good alternate.
    for bad in (b"", before[:-1], after, flip(before, -1)):
        prior.write_bytes(bad)
        reject(lib, root, inputs, ack)
    prior.unlink()
    prior.symlink_to("missing")
    reject(lib, root, inputs, ack)
    prior.unlink()
    # Actual absence replays across the floor and still detects prefix damage.
    with attempt(lib, root, inputs, ack) as (run, _, result):
        require(result == ack and not prior.exists(), "implicit repair")
        verify(run)
    log.write_bytes(flip(h.log, 262))
    reject(lib, root, inputs, ack)
    log.write_bytes(h.log)
    prior.write_bytes(before)
    # Reconciliation must bind the old floor and both new files.
    owner.write_bytes(successor)
    current.write_bytes(before)
    reject(lib, root, inputs, ack, publish=True)
    reject(lib, root, inputs, successor)
    current.unlink()
    # The new receipt alone permits verified fallback, never use of the old slot.
    for external in (ack, successor):
        with attempt(lib, root, inputs, external) as (run, catalog, result):
            require((catalog, result) == (after, successor), "wrong fallback generation")
            verify(run)
    current.write_bytes(after)
    reject(lib, root, inputs, reseal(ack, 9))
    owner.write_bytes(ack)
    reject(lib, root, inputs, successor, publish=True)
    require(owner.read_bytes() == ack, "stale receipt promoted")
    # Reuse an occupied slot A while preserving the newer acknowledged slot B.
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = Path(tmp)
        rotated = History(case, versions, records, parents, PROFILE)
        advance = prepare(lib, rotated, records, 2, rotate=True)
        middle, external = expected(h, 3, 1)
        crash(lib, case, advance, external, 4)
        with attempt(lib, case, advance, external) as (run, _, result):
            require(result == external, "inactive replacement promoted")
            verify(run)
        with attempt(lib, case, advance, external, publish=True) as (run, catalog, result):
            require((catalog, result) == expected(h, 5, 0), "slot rotation failed")
            verify(run)
        require((case / "db/rxv.b").read_bytes() == middle, "active slot overwritten")


def accepted(lib, root, source, full):
    """Check the two critical directory boundaries with accepted STF histories."""
    families = json.loads((source / "records.json").read_text())
    groups = [(k, {k: v}) for k, v in families.items()] if full else [("tiny", families)]
    # Check every signed version from the captured histories on both sides of publication.
    for name, group in groups:
        directory_path = root / name
        directory_path.mkdir()
        refs = combine(source, group, 4 if full else 10)
        require(len(refs) == (5 if full else 79), "incomplete signed history")
        versions = plan(source, refs, 8, directory_path, capture)
        records = [(directory_path / str(i)).read_bytes() for i in range(len(refs))]
        parents = [capture(source, i, ref)[0][:32] for i, ref in enumerate(refs)]
        h = History(directory_path, versions, records, parents, FULL if full else PROFILE)
        path = PathBuffer(lib, versions)

        def verify(run):
            """Compare each independent reconstruction with the full accepted capture."""
            # No previous sibling may supply a missing row or wire.
            for i, ref in enumerate(refs):
                path.recover(run, i)
                path.materialize()
                path.verify(capture(source, i, ref))

        exercise(lib, h, records, 3 if full else 9, verify, (4, 7))


def main():
    """Run interruption controls and optional signed histories outside ordinary CI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    # Child processes must load the parent's exact compiled image.
    if args.worker:
        worker(*args.worker)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = bind(native_bridge(root, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        controls(lib, root)
        # Tiny exercises a checkpoint after the common genesis.
        if args.tiny:
            accepted(lib, root, args.tiny, False)
        # Full has separate ticket and fallback anchors.
        if args.full:
            accepted(lib, root, args.full, True)
    print("verified publication controls passed", "-O" + args.level)


# Only the explicit offline driver may start a crash worker.
if __name__ == "__main__":
    main()
