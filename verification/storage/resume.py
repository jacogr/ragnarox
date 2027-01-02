#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Resume a verified nonempty prefix and append across forks in a fresh process."""

import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from order_checks import costs, invalid_journals, permutation
from incremental import BUILD, bind_path, digest, require
from matched import bind_library
from payload import verify
from prefix import bind_prefix, flip, le, tip
from prefix_pair import directory
from stream_writer import Stream, fresh, history, native, preflight, session


def build(out, level, source, large=False):
    """Compile the selected profile without changing ordinary project flags."""
    flags = ["-Dstorage_runs"] if large else []
    lib = verify.build_library(out, source, flags, level=level, libraries=(BUILD / "storage/sqlite3.o",))
    return bind_prefix(bind_path(bind_library(lib)))


def bind(lib, reuse=True, indexed=True):
    """Use the same image for initial publication, recovery and continuation."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_stream_limit.restype = size
    lib.reuse, lib.indexed = reuse, indexed
    lib.rx_resume.argtypes = [ptr, c.c_int, ptr, ptr, ptr, size, ptr, ptr, size,
                              ptr, ptr, size, ptr, size, ptr, size, ptr, size, c.c_bool, c.c_bool, ptr]
    lib.rx_resume.restype = c.c_bool
    return native(lib)


def projected(versions, count, reuse):
    """Derive expected successful reads and reverse comparisons from fixture paths."""
    reads = size = comparisons = 0
    # Each current record is mandatory even when its ancestors remain pinned.
    for i, version in enumerate(versions[:count]):
        path = version.path
        # The oracle uses path indices independent of the native hash comparison.
        if reuse and len(path) > 1 and path[-2] == i - 1:
            path = (i,)
        # Bounded reads scan the complete verified index from newest to oldest.
        for j in path:
            reads += 1
            size += versions[j].size
            comparisons += count - j
    return reads, size, comparisons


class Resumed(Stream):
    """Rebuild the writer without borrowing the incoming manifest or replay scratch."""

    def __init__(self, lib, case, count, *, rows=None, expected=None, capacity=None, length=None, edits=None):
        """Poison every temporary input immediately after the native call."""
        self.allocate(lib, case, case.n)
        self.keys = c.create_string_buffer(32 * count)
        manifest = c.create_string_buffer(b"".join(self.h.entries[:count]) if rows is None else rows)
        header = c.create_string_buffer(self.h.tips[count] if expected is None else expected)
        path = self.path
        capacity = len(self.scratch) if capacity is None else capacity
        length = len(path.storage) if length is None else length
        edits = path.capacity if edits is None else edits
        require(len(manifest) == count * 169 + 1 and len(header) == 214, "manifest dimensions")
        require(0 <= capacity <= len(self.scratch) and 0 <= length <= len(path.storage)
                and 0 <= edits <= path.capacity, "scratch dimensions")
        self.work = (c.c_uint64 * 5)()
        with directory(self.h.directory) as parent:
            self.opened = lib.rx_resume(self.handle, parent, self.h.identity, self.locations, self.targets,
                                        case.n, header, manifest, count, self.keys, self.scratch, capacity,
                                        path.storage, length, path.cells, path.limit, path.edits, edits,
                                        lib.reuse, lib.indexed, self.work)
        # Compare actual successful native reads to the independent path model.
        if self.opened:
            require(tuple(self.work[:2]) == projected(self.h.versions, count, lib.reuse)[:2], "replay work")
            expected = costs(self.h, count) if lib.indexed else (0, 0, 0)
            require(tuple(self.work[2:]) == expected, "index comparisons")
        # No partial statistics may escape an unsuccessful traversal.
        else:
            require(not any(self.work), "partial work")
        # Reusing the arena or the mutation buffer must never damage an old index entry.
        for buffer in (manifest, header, self.scratch, path.storage, path.cells, path.edits):
            c.memset(buffer, 0x55, len(buffer))
        path.reset()


def reject(lib, case, count, **changes):
    """No reader, descriptor ownership or disk change survives refused admission."""
    with unchanged(case.old.directory):
        stream = Resumed(lib, case, count, **changes)
        require(not stream.opened and not lib.rx_stream_reader(stream.handle)
                and not lib.rx_stream_close(stream.handle), "unsafe admission")


def seed(lib, case, count):
    """Close the original writer after an independently checked prefix."""
    with session(lib, case) as stream:
        # Preserve the actual publication order including competing forks.
        for i in range(count):
            stream.position(i)
            stream.put(i)


def controls(lib):
    """Reject altered metadata, incomplete replay and noncanonical journals under lock."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = history(Path(tmp))
        h, count = case.old, 11
        seed(lib, case, count)
        invalid_journals(case, lambda n, **kw: reject(lib, case, n, **kw))
        reject(lib, case, count - 1)
        reject(lib, case, count + 1)
        reject(lib, case, count, expected=flip(h.tips[count], -1))
        reject(lib, case, count, capacity=case.capacity - 1)
        reject(lib, case, count, length=sum(h.versions[j].size for j in h.versions[9].path) - 1)
        reject(lib, case, count, edits=1)
        rows = b"".join(h.entries[:count])
        # Include the off-path sibling root, signed wire, depth, parent, digest and length.
        for offset in (0, 32, 64, 96, 97, 129, 161):
            reject(lib, case, count, rows=flip(rows, 2 * 169 + offset))
        # Equal roots cannot justify substituting the other sibling as signed parent.
        reject(lib, case, count, rows=rows[:3*169+97] + h.entries[2][:32] + rows[3*169+129:])
        reject(lib, case, count, rows=flip(rows, 10 * 169 + 97))
        log = Path(tmp) / "db/log"
        original = log.read_bytes()
        # Even the first byte of a matching successor belongs to a different recovery protocol.
        for damaged in (original[:-1], flip(original, 262), h.log[:len(original) + 1]):
            log.write_bytes(damaged)
            reject(lib, case, count)
        log.write_bytes(original)
        stream = Resumed(lib, case, count)
        require(stream.opened, "failed recovery leaked gate")
        reject(lib, case, count)
        require(lib.rx_stream_close(stream.handle), "release gate")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = history(Path(tmp))
        seed(lib, case, 1)
        h = case.old
        disk = Path(tmp) / "db"
        original = case.records[0]
        # Reseal every layer after changing the value under the unchanged GP root.
        raw = flip(original[:-32], -1)
        damaged = raw + digest(raw)
        # A valid transaction chain alone cannot authorize an upsert or a false state.
        for tag, record in ((1, original), (0, damaged)):
            row = h.entries[0][:129] + digest(record) + le(len(record))
            payload = bytes([tag]) + le(32) + row[:32] + le(len(record)) + record
            header = tip(h.identity, 1, 213 + len(payload), h.tips[0][-32:], payload)
            (disk / "log").write_bytes(header + payload)
            (disk / "tip").write_bytes(header)
            reject(lib, case, 1, rows=row, expected=header)


def boundaries(lib):
    """Check every synthetic prefix including both equal-root children and checkpoint sides."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = history(Path(tmp))
        seed(lib, case, 1)
        # Reopen at every generation so no previous writer can supply a path.
        for count in range(1, case.n + 1):
            stream = Resumed(lib, case, count)
            require(stream.opened, ("prefix refused", count))
            # Verify all existing states before committing the next single row.
            try:
                case.paths(lib, case.old, stream.reader(), reversed(range(count)))
                # The last admission has a full index and no further candidate.
                if count < case.n:
                    stream.position(count)
                    stream.put(count)
            # All path and lock ownership ends at this boundary.
            finally:
                require(lib.rx_stream_close(stream.handle), "prefix release")


def worker(args):
    """Rebuild all oracle data from fixtures in a process with no original handles."""
    library, folder, name = args.worker
    lib = bind(c.CDLL(library), not args.exhaustive, not (args.linear or args.exhaustive))
    case = history(Path(folder), name, args.captures)
    stream = Resumed(lib, case, args.count)
    require(stream.opened, "resume refused")
    # Always release a successfully resumed session except at deliberate process exits.
    try:
        case.paths(lib, case.old, stream.reader(), reversed(range(args.count)))
        # Interrupt the checkpoint only after one successful resumed delta.
        for i in range(args.count, case.n):
            # Challenge the recovered index with a duplicate and a mismatched checkpoint parent.
            if name == "fork" and not args.stop:
                preflight(stream, i)
            stream.position(i)
            stream.put(i, stop=args.stop if i == 10 else 0)
        require(not args.stop, "missed exit")
        c.memset(stream.path.storage, 0xCC, len(stream.path.storage))
        case.paths(lib, case.old, stream.reader(), reversed(range(case.n)))
    # Release both the recovered index and the original stable gate.
    finally:
        require(lib.rx_stream_close(stream.handle), "resume close")


def extend(lib, case, count, name="fork", captures=None, stop=0):
    """Launch a new process against the independently selected generation."""
    cmd = [sys.executable, "-B", __file__, "--worker", lib._name, case.old.directory, name,
           "--count", str(count), "--stop", str(stop)]
    # Signed histories are derived from the same immutable capture set on each open.
    if captures:
        cmd.extend(["--captures", captures])
    # Worker admission must use the same path policy as its parent.
    if not lib.reuse:
        cmd.append("--exhaustive")
    # The previous reuse policy keeps the chronological scans.
    elif not lib.indexed:
        cmd.append("--linear")
    result = subprocess.run(cmd, close_fds=True, timeout=180)
    require(result.returncode == (77 if stop else 0), ("resume worker", count, stop, result.returncode))


def interrupted(lib):
    """Re-admit only published checkpoints and preserve unpublished tails byte for byte."""
    # The checkpoint at index ten separates an empty branch from a later sibling switch.
    for stop in range(1, 10):
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            case = history(Path(tmp))
            seed(lib, case, 9)
            extend(lib, case, 9, stop=stop)
            h = case.old
            end = int.from_bytes(h.tips[10][109:117], "little")
            length = {1: end + 213, 2: end + 214}.get(stop, int.from_bytes(h.tips[11][109:117], "little"))
            require((Path(tmp) / "db/log").read_bytes() == h.log[:length], ("extent", stop))
            reject(lib, case, 10)
            # Before rename, read the advertised history but never overwrite an unowned tail.
            if stop < 7:
                fresh(lib, case, 10)
            # After rename, refuse the stale tip and continue without republishing the checkpoint.
            else:
                extend(lib, case, 11)
                fresh(lib, case, case.n)


def exercise(lib, name, count, captures=None):
    """Compare every old and new version before and after the second writer closes."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = history(Path(tmp), name, captures)
        seed(lib, case, count)
        extend(lib, case, count, name, captures)
        fresh(lib, case, case.n, name, captures)
        print(name, count, "recovered", case.n - count, "appended")


def main():
    """Run only isolated offline correctness cases."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--exhaustive", action="store_true")
    mode.add_argument("--linear", action="store_true")
    parser.add_argument("--large", action="store_true")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=3)
    parser.add_argument("--captures", type=Path)
    parser.add_argument("--count", type=int)
    parser.add_argument("--stop", type=int, default=0)
    args = parser.parse_args()
    # Workers load the exact parent image and independent oracle.
    if args.worker:
        worker(args)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        image = build(Path(tmp), "-O" + args.level, Path(__file__).with_suffix(".xlls"), args.large)
        lib = bind(image, not args.exhaustive, not (args.linear or args.exhaustive))
        require(lib.rx_stream_limit() == (4096 if args.large else 1024), "profile")
        permutation(lib)
        controls(lib)
        boundaries(lib)
        interrupted(lib)
        exercise(lib, "fork", 3)
        # Include real signed checkpoint and branch transitions when available.
        if args.tiny:
            exercise(lib, "tiny", 39, args.tiny)
        # Each Full family has an independent store identity.
        if args.full:
            exercise(lib, "fallback", 3, args.full)
            exercise(lib, "ticket", 3, args.full)
    print("verified resumed writer", "indexed" if lib.indexed else "linear" if lib.reuse else "exhaustive", "-O" + args.level)


# Only the explicit offline driver starts workers.
if __name__ == "__main__":
    main()
