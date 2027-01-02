#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare checkpoint distances on the same accepted Tiny transitions and Full forks."""

import argparse
from collections import defaultdict
import ctypes as c
from dataclasses import dataclass
from hashlib import blake2b
import json
import os
from pathlib import Path
import random
import resource
import sys
import tempfile
from time import perf_counter_ns, process_time_ns

from admission import BUILD, FULL, PROFILE, latency, library, load, natural, opened, prepare, restore, tree, written
from arena import Row
from matched import native_library
from payload import sweep

SIZE = c.c_uint64
CELLS = 65536


def require(ok, label):
    """Keep validation enabled under optimized Python."""
    # Do not publish a measurement after any failed operation.
    if not ok:
        raise ValueError(label)


def digest(data):
    """Return the full local commitment."""
    return blake2b(data, digest_size=32).digest()


def encode(wire, root, depth, edits):
    """Frame sorted replacement bytes, distinguishing deletion from an empty put."""
    raw = bytearray(b"RXD1" + bytes([depth]) + root + natural(len(wire)) + wire + natural(len(edits)))
    # Order is checked again by the native arena.
    for key, value in edits:
        raw.extend(key)
        raw.extend(b"\0" if value is None else natural(1 + len(value)) + value)
    return bytes(raw) + digest(raw)


@dataclass(frozen=True)
class Version:
    """Trusted fixture metadata including the path from the nearest checkpoint."""

    target: bytes
    path: tuple
    size: int
    count: int
    edits: int


def plan(directory, records, stride, staging, read=load):
    """Derive each edit set from its actual parent, never the last insertion."""
    versions, positions = [], {}
    # Re-read parents independently so source preparation holds only two maps.
    for i, record in enumerate(records):
        wire, state, _, _, header, *_ = read(directory, i, record)
        rows, prior = {}, {}
        root = restore(state, rows, False)
        label = digest(header)
        require(wire.startswith(header) and label not in positions, "header identity")
        path = ()
        # Genesis and every stride boundary are self-contained.
        if i:
            parent = positions[wire[:32]]
            previous = versions[parent]
            require(previous.target[32:64] == wire[32:64], "wrong parent root")
            # Full siblings can return to the same genesis after another branch.
            if len(previous.path) < stride:
                path = previous.path
                restore(read(directory, parent, records[parent])[1], prior, False)
        keys = sorted(k for k in rows.keys() | prior.keys() if rows.get(k) != prior.get(k))
        edits = [(k, rows.get(k)) for k in keys]
        data = encode(wire, root, len(path), edits)
        (staging / str(i)).write_bytes(data)
        target = label + root + digest(wire) + bytes([len(path)])
        versions.append(Version(target, path + (i,), len(data), len(rows), len(edits)))
        positions[label] = i
    return versions


def bridge(out, level, source=Path(__file__).with_suffix(".xlls")):
    """Compile the native path and both existing transactional adapters."""
    return bind_path(library(out, level, source))


def native_bridge(out, level, source, *, flags=()):
    """Bind the same path operations for journal-only fixtures."""
    return bind_path(native_library(out, level, source, flags=flags))


def bind_path(lib):
    """Bind path operations for both local builds and fresh reader processes."""
    ptr = c.c_void_p
    lib.rx_sizes.argtypes = [ptr]
    lib.rx_sizes.restype = None
    lib.rx_start.argtypes = [ptr, ptr, SIZE]
    lib.rx_step.argtypes = [ptr, ptr, ptr, ptr, SIZE, ptr, SIZE, c.c_bool]
    lib.rx_materialize.argtypes = [ptr, ptr, SIZE, ptr, ptr]
    lib.rx_start.restype = lib.rx_step.restype = lib.rx_materialize.restype = c.c_bool
    return lib


class Bytes(c.Structure):
    """Read native slices with explicit lengths."""

    _fields_ = [("data", c.c_void_p), ("length", SIZE)]


class PathBuffer:
    """One reusable path, independent of the number of retained versions."""

    def __init__(self, lib, versions, cells=CELLS):
        """Allocate for the largest path and fail closed on cell exhaustion."""
        sizes = (SIZE * 5)()
        lib.rx_sizes(sizes)
        require(sizes[3:] == [c.sizeof(Row), 97], "native layouts")
        self.lib, self.versions, self.limit = lib, versions, cells
        self.path = c.create_string_buffer(sizes[0])
        self.cells = c.create_string_buffer(cells * sizes[1])
        self.capacity = max(v.edits for v in versions)
        self.edits = c.create_string_buffer(self.capacity * sizes[2])
        self.rows = (Row * max(v.count for v in versions))()
        self.wire, self.used = Bytes(), SIZE()
        self.storage = c.create_string_buffer(max(sum(versions[j].size for j in v.path) for v in versions))
        self.reset()

    def reset(self):
        """Expire all previous views and record borrows."""
        require(self.lib.rx_start(self.path, self.cells, self.limit), "arena initialization")
        self.offset = 0
        self.current = None

    def step(self, run, index, put=False):
        """Read or publish a single record at the next disjoint byte offset."""
        v = self.versions[index]
        require(self.offset + v.size <= len(self.storage), "record capacity")
        ok = self.lib.rx_step(run, self.path, v.target, c.byref(self.storage, self.offset), v.size,
                              self.edits, self.capacity, put)
        require(ok, ("put" if put else "get", index))
        self.offset += v.size
        self.current = index

    def publish(self, run, i, data):
        """Restore the actual parent on a branch switch and pin the new record."""
        v = self.versions[i]
        require(len(data) == v.size, "changed staging length")
        # Reset only when the next version is a complete map.
        if len(v.path) == 1:
            self.reset()
        # Charge the writer for restoring a competing parent.
        elif self.current != v.path[-2]:
            self.recover(run, v.path[-2])
        require(self.offset + v.size <= len(self.storage), "write capacity")
        c.memmove(c.byref(self.storage, self.offset), data, v.size)
        self.step(run, i, True)

    def recover(self, run, index):
        """Start from the exact selected checkpoint and replay only its path."""
        self.reset()
        # The target list comes from the independently accepted signed history.
        for j in self.versions[index].path:
            self.step(run, j)

    def materialize(self):
        """Obtain ordered descriptors before stopping the read timer."""
        n = self.versions[self.current].count
        require(self.lib.rx_materialize(self.path, self.rows, n, c.byref(self.wire), c.byref(self.used)),
                "ordered view")

    def verify(self, parts):
        """Compare every key, value and signed byte outside the timed interval."""
        rows = {}
        root = restore(parts[1], rows, False)
        require(c.string_at(self.wire.data, self.wire.length) == parts[0], "signed wire")
        actual = [(bytes(r.key), c.string_at(r.data, r.length)) for r in self.rows[:len(rows)]]
        require(actual == sorted(rows.items()) and tree(dict(actual))[0] == root, "ordered state or root")


def measure(lib, directory, records, profile, native, stride, times, cpu):
    """Keep encoding, allocation and independent comparisons outside operation timings."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        staging = Path(tmp)
        db = staging / "store"
        db.mkdir()
        versions = plan(directory, records, stride, staging)
        path = PathBuffer(lib, versions)
        identity = os.urandom(32) + versions[0].target[:32] + profile + bytes(1)
        space = len(versions), sum(v.size + 213 + 17 + 32 for v in versions)
        before = written()
        with opened(lib, native, True, db, identity, records, times, space=space) as run:
            # Include branch switches and native validation in the write interval.
            for i, v in enumerate(versions):
                data = (staging / str(i)).read_bytes()
                start, tick = perf_counter_ns(), process_time_ns()
                path.publish(run, i, data)
                cpu["put"] += process_time_ns() - tick
                times["put"].append(perf_counter_ns() - start)
        after = written()
        writes = None if before is None or after is None or after < before else after - before
        files = sum(p.stat().st_size for p in db.rglob("*") if p.is_file())
        order = list(range(len(records)))
        random.Random(639).shuffle(order)
        peak = 0
        with opened(lib, native, False, db, identity, records, times, space=space) as run:
            # Discard all path handles between shuffled reads, including siblings.
            for position, i in enumerate(order):
                start, tick = perf_counter_ns(), process_time_ns()
                path.recover(run, i)
                path.materialize()
                cpu["get"] += process_time_ns() - tick
                elapsed = perf_counter_ns() - start
                times["get"].append(elapsed)
                # Reopen includes adapter recovery, excluding host allocation.
                if not position:
                    times["first"].append(times["reopen"][-1] + elapsed)
                peak = max(peak, path.used.value)
                path.verify(load(directory, i, records[i]))
        return dict(records=len(records), file_bytes=files, writes=writes, peak_cells=peak,
                    path_bytes=len(path.storage), payload=sum(v.size for v in versions))


def run(directory, level, native, stride, full):
    """Use one worker per arm so process peak RSS and write accounting stay separate."""
    families = json.loads((directory / "records.json").read_text())
    expected = {"fallback": 5, "ticket": 5} if full else {
        name: steps + 1 for name, (steps, _) in sweep.FAMILIES.items()
    }
    require({k: len(v) for k, v in families.items()} == expected, "wrong or incomplete capture")
    times, cpu, results = defaultdict(list), defaultdict(int), {}
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level)
        # Compare all sibling families under distinct store identities.
        for name, records in families.items():
            results[name] = measure(lib, directory / name, records, FULL if full else PROFILE,
                                    native, stride, times, cpu)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(level=level, native=native, stride=stride, full=full, families=results,
                peak_bytes=rss if sys.platform == "darwin" else rss * 1024, cpu_ns=dict(cpu),
                wall_ns={k: dict(total=sum(v), **latency(v)) for k, v in times.items()})


def main():
    """Prepare accepted inputs once, then run each chosen arm in a separate process."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--prepare", type=Path, metavar="VECTORS")
    parser.add_argument("--native", action="store_true")
    parser.add_argument("--stride", type=int, choices=(1, 8), default=8)
    args = parser.parse_args()
    level = "-O" + args.level
    # Preparation uses the existing signed STF capture before timing any store.
    if args.prepare:
        args.directory.mkdir()
        prepare(args.directory, args.prepare, level, args.full)
    # A worker accepts only a local capture generated by the preparation step.
    else:
        print(json.dumps(run(args.directory, level, args.native, args.stride, args.full), sort_keys=True))


# Importing the bridge must not start a benchmark.
if __name__ == "__main__":
    main()
