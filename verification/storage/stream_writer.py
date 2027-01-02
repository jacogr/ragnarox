#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Untimed per-row verification of a fresh long-lived bounded journal writer."""

import argparse
from contextlib import contextmanager
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile

from generation_copy import Case, inventory
from incremental import BUILD, PROFILE, PathBuffer, Version, bind_path, digest, encode, require, tree
from prefix import History, bind_prefix, build, flip, le, tip
from prefix_pair import bind, directory
from reopen import bind_reader


def native(lib):
    """Use one compiled image for the stream, resident writer and verified reader."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_stream_size.restype = size
    lib.rx_stream_open.argtypes = [ptr, c.c_int, ptr, ptr, ptr, size]
    lib.rx_stream_reader.argtypes = lib.rx_stream_close.argtypes = [ptr]
    lib.rx_stream_reader.restype = ptr
    lib.rx_stream_put.argtypes = [ptr, ptr, ptr, ptr, ptr, size, ptr, size, ptr, size, c.c_int, ptr]
    lib.rx_stream_open.restype = lib.rx_stream_close.restype = lib.rx_stream_put.restype = c.c_bool
    return bind(bind_reader(bind_path(bind_prefix(lib))))


def history(root, name="fork", captures=None):
    """Extend one synthetic branch past a checkpoint and then return to its sibling."""
    case = Case(root, None, bytes(32), name, captures)
    # Signed fixtures already contain their complete canonical paths.
    if name != "fork":
        return case
    versions = case.old.versions
    parents = [entry[97:129] for entry in case.old.entries]
    # The empty branch reaches depth eight at index ten. The last row extends B.
    for i, parent in enumerate((3, 5, 6, 7, 8, 9, 10, 4), 5):
        prior = versions[parent]
        path = prior.path if len(prior.path) < 8 else ()
        wire = prior.target[:64] + bytes([i])
        state = case.states[parent]
        root_hash = tree(state)[0]
        record = encode(wire, root_hash, len(path), [])
        target = digest(wire) + root_hash + digest(wire) + bytes([len(path)])
        versions.append(Version(target, path + (i,), len(record), len(state), 0))
        case.states.append(state)
        case.records.append(record)
        parents.append(prior.target[:32])
    case.old = History(root, versions, case.records, parents, PROFILE)
    case.n = len(versions)
    case.capacity = max(v.size for v in versions) + 49
    return case


def successor(h, index, row, data):
    """Independently seal a candidate, including intentional invalid-key controls."""
    payload = bytes(1) + le(32) + row[:32] + le(len(data)) + data
    prior = h.tips[index]
    end = int.from_bytes(prior[109:117], "little") + 213 + len(payload)
    return tip(h.identity, index + 1, end, prior[-32:], payload)


class Stream:
    """Pin only fixed native metadata, the path and one mutation workspace."""

    def __init__(self, lib, case, limit):
        """Use the host oracle only to allocate and check the test workload."""
        self.allocate(lib, case, limit)
        with directory(self.h.directory) as parent:
            self.opened = lib.rx_stream_open(self.handle, parent, self.h.identity, self.locations, self.targets, limit)

    def allocate(self, lib, case, limit):
        """Share disjoint writer buffers between fresh and resumed sessions."""
        self.lib, self.case, self.h = lib, case, case.old
        self.handle = c.create_string_buffer(lib.rx_stream_size())
        self.locations = c.create_string_buffer(limit * lib.rx_location_bytes())
        self.targets = c.create_string_buffer(limit * 97)
        self.scratch = c.create_string_buffer(case.capacity)
        self.path = PathBuffer(lib, self.h.versions)

    def reader(self):
        """Acquire the read-only adapter for this still-live session."""
        run = self.lib.rx_stream_reader(self.handle)
        require(run, "reader unavailable")
        return run

    def position(self, i):
        """Match the same parent restoration and resets as PathBuffer.publish."""
        v = self.h.versions[i]
        # Genesis and every checkpoint have a self-contained map.
        if len(v.path) == 1:
            self.path.reset()
        # A branch switch needs the actual earlier path from verified disk bytes.
        elif self.path.current != v.path[-2]:
            self.path.recover(self.reader(), v.path[-2])

    def put(self, i, *, row=None, data=None, expected=None, capacity=None, edits=None, stop=0, refuse=False):
        """Pin the path bytes, then overwrite the complete independent mutation buffer."""
        path = self.path
        row = self.h.entries[i] if row is None else row
        data = self.case.records[i] if data is None else data
        expected = self.h.tips[i + 1] if expected is None else expected
        capacity = len(self.scratch) if capacity is None else capacity
        edits = path.capacity if edits is None else edits
        require(len(row) == 169 and len(expected) == 213 and capacity <= len(self.scratch), "input ABI")
        require(path.offset + len(data) <= len(path.storage), "path space")
        address = c.byref(path.storage, path.offset)
        c.memmove(address, data, len(data))
        entry = c.create_string_buffer(row)
        before = bytes(path.path)
        receipt = c.create_string_buffer(213)
        ok = self.lib.rx_stream_put(self.handle, path.path, entry, expected, address, len(data),
                                    path.edits, edits, self.scratch, capacity, stop, receipt)
        c.memset(self.scratch, 0xA5, len(self.scratch))
        c.memset(entry, 0x55, len(entry))
        # Neither an input error nor an uncertain publication returns a receipt.
        if refuse:
            require(not ok and not any(bytes(receipt)) and bytes(path.path) == before, ("unsafe refusal", i))
            return
        require(ok and bytes(receipt) == expected, ("wrong receipt", i))
        path.current = i
        path.offset += len(data)
        disk = self.h.directory / "db"
        end = int.from_bytes(expected[109:117], "little")
        require((disk / "tip").read_bytes() == expected and (disk / "log").read_bytes() == self.h.log[:end],
                ("journal mismatch", i))

    def reject(self, i, **options):
        """A preflight refusal cannot change the gate, journal, tip or prior reader."""
        before = inventory(self.h.directory)
        self.position(i)
        self.put(i, refuse=True, **options)
        require(inventory(self.h.directory) == before, "preflight changed disk")
        self.reader()
        self.path.reset()


@contextmanager
def session(lib, case, limit=None):
    """Hold the same stable lock through every row and all poisoned reads."""
    stream = Stream(lib, case, case.n if limit is None else limit)
    require(stream.opened, "stream open")
    # Release the session on verification errors too.
    try:
        yield stream
    # An uncertain writer remains closable exactly once.
    finally:
        require(lib.rx_stream_close(stream.handle), "stream close")
        require(not lib.rx_stream_reader(stream.handle) and not lib.rx_stream_close(stream.handle), "expired session")


def preflight(stream, i):
    """Reject malformed candidates before any bytes can reach publication."""
    h, case = stream.h, stream.case
    entry = h.entries[i]
    # Exercise exact staging, edit and identity requirements at genesis.
    if i == 0:
        stream.reject(i, capacity=len(case.records[i]) + 48)
        stream.reject(i, edits=0)
        stream.reject(i, expected=flip(h.tips[1], -1))
        stream.reject(i, row=flip(entry, 32))
        stream.reject(i, row=flip(entry, 129))
        stream.reject(i, data=flip(case.records[i], -1))
    # A duplicate key must fail even with a matching expected transaction header.
    elif i == 3:
        duplicate = h.versions[2].target[:32] + entry[32:]
        stream.reject(i, row=duplicate, expected=successor(h, i, duplicate, case.records[i]))
        stream.reject(i, row=entry[:97] + h.versions[2].target[:32] + entry[129:])
    # Depth zero still requires the correct earlier signed parent at a checkpoint.
    elif i == 10:
        stream.reject(i, row=entry[:97] + h.versions[2].target[:32] + entry[129:])


def recover(lib, case, count):
    """Admit only the exact independently expected disk tip and all committed rows."""
    h = case.old
    observed = (h.directory / "db/tip").read_bytes()
    with h.recover(lib, count, h.initial, observed=observed) as (run, _, _):
        case.paths(lib, h, run, reversed(range(count)))


def worker(args):
    """Open with a fresh process image or terminate at the requested publication cut."""
    library, folder, name = args.worker
    lib = native(c.CDLL(library))
    case = history(Path(folder), name, args.captures)
    # Interrupted runs include two competing siblings before the candidate.
    if args.stop:
        with session(lib, case) as stream:
            # Interrupt only the fourth publication.
            for i in range(4):
                stream.position(i)
                stream.put(i, stop=args.stop if i == 3 else 0)
        raise RuntimeError("missed exit")
    recover(lib, case, args.count)


def fresh(lib, case, count, name="fork", captures=None, stop=0):
    """No writer pointer, borrowed path or oracle map may enter the recovery process."""
    cmd = [sys.executable, "-B", __file__, "--worker", lib._name, case.old.directory, name,
           "--count", str(count), "--stop", str(stop)]
    # Only signed cases need the independent captures.
    if captures:
        cmd.extend(["--captures", captures])
    result = subprocess.run(cmd, close_fds=True, timeout=120)
    require(result.returncode == (77 if stop else 0), ("worker exit", stop, result.returncode))


def controls(lib):
    """Distinguish preflight refusal, uncertain publication and committed retry boundaries."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = history(Path(tmp))
        # Unsupported capacities must not even create an empty store.
        for limit in (0, 1025):
            require(not Stream(lib, case, limit).opened and not any(Path(tmp).iterdir()), "admitted invalid limit")
        with session(lib, case, 3) as stream:
            # Fill the index completely and refuse the next valid insert.
            for i in range(3):
                stream.position(i)
                stream.put(i)
            stream.reject(3)
            case.paths(lib, case.old, stream.reader(), (2, 1, 0))
        fresh(lib, case, 3)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        case = history(Path(tmp))
        # Exercise the largest supported index before damaging an advertised value.
        with session(lib, case, 1024) as stream:
            stream.position(0)
            stream.put(0)
            stream.position(1)
            path = PathBuffer(lib, case.old.versions)
            log = Path(tmp) / "db/log"
            log.write_bytes(flip(log.read_bytes(), -1))
            require(not lib.rx_step(stream.reader(), path.path, case.old.versions[0].target, path.storage,
                                    case.old.versions[0].size, path.edits, path.capacity, False), "damaged read")
            require(not lib.rx_stream_reader(stream.handle), "read failure did not fence")
            before = inventory(Path(tmp))
            stream.put(1, refuse=True)
            require(inventory(Path(tmp)) == before, "appended after damaged read")
    # Failed rename preparation, uncertain success and unexpected staging all fence the writer.
    for mode in ("blocked", "lost", "surplus"):
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            case = history(Path(tmp))
            disk = Path(tmp) / "db"
            h = case.old
            end = int.from_bytes(h.tips[3][109:117], "little")
            with session(lib, case) as stream:
                # The next publication switches to the earlier sibling.
                for i in range(3):
                    stream.position(i)
                    stream.put(i)
                stream.position(3)
                borrowed = stream.reader()
                # Block the tip staging file after the entire log append.
                if mode == "blocked":
                    (disk / "rxv.pending").mkdir()
                # Even a matching unpublished prefix is foreign to this fresh writer.
                elif mode == "surplus":
                    with (disk / "log").open("ab") as log:
                        log.write(h.log[end:end + 17])
                stream.put(3, stop=-1 if mode == "lost" else 0, refuse=True)
                require(not lib.rx_stream_reader(stream.handle), "uncertain reader")
                path = PathBuffer(lib, h.versions)
                require(not lib.rx_step(borrowed, path.path, h.versions[0].target, path.storage,
                                        h.versions[0].size, path.edits, path.capacity, False), "borrow survived fence")
                before = inventory(Path(tmp))
                stream.put(3, refuse=True)
                require(inventory(Path(tmp)) == before, "fenced writer changed disk")
                length = end + 17 if mode == "surplus" else int.from_bytes(h.tips[4][109:117], "little")
                require((disk / "log").read_bytes() == h.log[:length], "wrong uncertain extent")
            fresh(lib, case, 4 if mode == "lost" else 3)
    # Recover independently on both sides of each per-row publication barrier.
    for stop in range(1, 10):
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            case = history(Path(tmp))
            fresh(lib, case, 0, stop=stop)
            h = case.old
            end = int.from_bytes(h.tips[3][109:117], "little")
            length = {1: end + 213, 2: end + 214}.get(stop, int.from_bytes(h.tips[4][109:117], "little"))
            require((Path(tmp) / "db/log").read_bytes() == h.log[:length], ("unexpected tail", stop))
            fresh(lib, case, 4 if stop >= 7 else 3)


def exercise(lib, name, captures=None):
    """Compare every append with an independent oracle and the resident native writer."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        resident, bounded = root / "resident", root / "bounded"
        resident.mkdir()
        bounded.mkdir()
        case = history(resident, name, captures)
        h = case.old
        h.publish(lib, case.records)
        h.directory = bounded
        with session(lib, case) as stream:
            # Publish the entire fork set without restarting or retaining earlier staging.
            for i in range(case.n):
                # The synthetic fixture includes adversarial candidates at known positions.
                if name == "fork":
                    preflight(stream, i)
                stream.position(i)
                stream.put(i)
            c.memset(stream.path.storage, 0xCC, len(stream.path.storage))
            case.paths(lib, h, stream.reader(), reversed(range(case.n)))
        # Every operation and final header must match the resident format byte for byte.
        for member in ("log", "tip"):
            require((resident / "db" / member).read_bytes() == (bounded / "db" / member).read_bytes(),
                    ("resident mismatch", member))
        fresh(lib, case, case.n, name, captures)
        print(name, case.n, "rows", len(h.log), "log bytes", case.capacity, "mutation bytes",
              len(stream.path.storage), "path bytes", stream.path.capacity, "edits")


def main():
    """Run correctness controls only, outside the measured writer comparison."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=3)
    parser.add_argument("--captures", type=Path)
    parser.add_argument("--count", type=int)
    parser.add_argument("--stop", type=int, default=0)
    args = parser.parse_args()
    # Child processes use the exact same image for interrupted commits and reopen.
    if args.worker:
        worker(args)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = native(build(Path(tmp), "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        controls(lib)
        exercise(lib, "fork")
        # Include the signed checkpoint and branch-switch cohort.
        if args.tiny:
            exercise(lib, "tiny", args.tiny)
        # Each Full family starts from its own independent genesis.
        if args.full:
            exercise(lib, "fallback", args.full)
            exercise(lib, "ticket", args.full)
    print("verified long-lived writer", "-O" + args.level)


# Only the explicit offline driver starts workers.
if __name__ == "__main__":
    main()
