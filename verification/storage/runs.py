#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Untimed differential checks for an isolated chronological key index."""

import argparse
import ctypes as c
from pathlib import Path
import random
import tempfile

from incremental import BUILD, bridge, digest, require

LIMIT = 4096
WORD = c.c_uint64
BOUNDARIES = {0, 1, 3, 999, 1023, 1024, 1025, 2047, 2049, 4095, 4096} | {1 << i for i in range(13)}
MISSING = bytes([255]) * 32


def bind(lib):
    """Match the native index and ordinary stream descriptor layouts."""
    ptr = c.c_void_p
    lib.rx_runs_sizes.argtypes = [ptr]
    lib.rx_runs_sizes.restype = None
    lib.rx_runs_append.argtypes = [ptr, ptr, ptr, ptr, WORD, WORD, ptr, ptr, ptr, ptr, c.c_bool]
    lib.rx_runs_append.restype = c.c_bool
    lib.rx_runs_query.argtypes = [ptr, ptr, WORD, ptr, ptr, c.c_bool]
    lib.rx_runs_query.restype = WORD
    sizes = (WORD * 6)()
    lib.rx_runs_sizes(sizes)
    require(sizes[:5] == [8192, 8208, 32, 97, 64], "native layouts")
    return sizes


class Index:
    """Hold only fixed native buffers and the owner's published count."""

    def __init__(self, lib, sizes):
        """Keep old key slices anchored in one stationary target array."""
        self.lib, self.count = lib, 0
        self.runs = (c.c_uint16 * LIMIT)()
        self.plan = c.create_string_buffer(sizes[1])
        self.targets = c.create_string_buffer(LIMIT * sizes[3])
        self.locations = c.create_string_buffer(LIMIT * sizes[4])

    def snapshot(self):
        """Include uninitialized slots so even a speculative store is observable."""
        return self.count, bytes(self.runs), bytes(self.targets), bytes(self.locations)

    def append(self, key, parent, prior, *, limit=LIMIT, install=True, refuse=False):
        """Expose a new count only after the standalone native install succeeds."""
        cost, pos = (WORD * 4)(), WORD(LIMIT + 1)
        target = key + digest(key) + digest(key) + bytes([self.count & 7])
        require(len(target) == 97 and len(parent) == 32, "input widths")
        before = self.snapshot() if refuse or not install else None
        ok = self.lib.rx_runs_append(self.runs, self.plan, self.targets, self.locations, self.count, limit,
                                     target, parent, cost, c.byref(pos), install)
        require(ok != refuse, ("append", self.count, limit))
        # Neither rejected input nor abandoned preparation can change published bytes.
        if before is not None:
            require(before == self.snapshot(), "partial publication")
        # A refused append must never report an accepted parent.
        if refuse:
            require(pos.value == LIMIT + 1, "parent on failure")
            return
        require(pos.value == prior, "wrong chronological parent")
        # Count every staged and installed ordinal store, including self copies.
        if install:
            self.count += 1
            width = self.count & -self.count
            require(cost[3] == 3 * width - 1, "merge movement")
        return tuple(cost)

    def query(self, key, expected):
        """Compare every hit or miss with both a host oracle and a native reverse scan."""
        costs = []
        # The native linear comparison receives identical chronological targets.
        for linear in (False, True):
            checks = WORD()
            at = self.lib.rx_runs_query(self.runs, self.targets, self.count, key, c.byref(checks), linear)
            require(at == expected, ("lookup", self.count, expected, at))
            costs.append(checks.value)
        require(costs[1] == self.count - expected if expected < self.count else costs[1] == self.count,
                "linear comparison count")
        return costs

    def verify(self, keys, previous):
        """Rebuild the order directly from chronology and verify old location ownership."""
        n = self.count
        order, start = [], 0
        # Independently partition from largest to smallest set bit.
        for bit in reversed(range(n.bit_length())):
            width = 1 << bit
            # Only a set bit contributes a chronological run.
            if n & width:
                order.extend(sorted(range(start, start + width), key=keys.__getitem__))
                start += width
        require(self.runs[:n] == order, ("rebuilt permutation", n))
        old, targets, locations = previous
        require(self.targets[:97*old] == targets and self.locations[:64*old] == locations, "changed old metadata")
        # Check the native borrowed pointer, length and fixture offset of every new location.
        for i in range(old, n):
            address, length, _, _, _, _, offset, size = (WORD * 8).from_buffer(self.locations, 64*i)
            require(address == c.addressof(self.targets) + i*97 and length == 32 and offset == i and size == 0,
                    "location lifetime")
            require(c.string_at(address, 32) == keys[i], "location identity")
        return n, self.targets[:97*n], self.locations[:64*n]


def exercise(lib, sizes, name, keys):
    """Exercise exact hits, misses, duplicates, parent precedence, capacity and rebuilds."""
    index = Index(lib, sizes)
    old = (0, b"", b"")
    totals, queries = [0] * 4, [0, 0]
    peak = 0
    require(len(set(keys)) == LIMIT + 1 and MISSING not in keys, "key census")
    # Use the same nonconsecutive parent schedule across all key orderings.
    for i, key in enumerate(keys):
        prior = (i - 1) // 2 if i else 0
        parent = keys[prior] if i else bytes(32)
        # One absent query per prefix and one successful lookup per nonempty prefix.
        for query, wanted in ((MISSING, i), (parent, prior)):
            counts = index.query(query, wanted)
            queries = [x + y for x, y in zip(queries, counts)]
        # Reconstruct sorted runs independently at powers of two and their neighbors.
        if i in BOUNDARIES:
            old = index.verify(keys, old)
            index.append(key, parent, prior, limit=i, refuse=True)
            index.append(key, parent, prior, limit=LIMIT + 1, refuse=True)
            # Check early duplicates, forward and self references even when a run boundary moves.
            if 0 < i < LIMIT:
                index.append(keys[0], parent, prior, refuse=True)
                index.append(keys[i - 1], parent, prior, refuse=True)
                index.append(key, key, prior, refuse=True)
                index.append(key, keys[i + 1], prior, refuse=True)
                index.append(key, MISSING, prior, refuse=True)
            # Abandon a legal preflight before retrying with poisoned staging.
            if i < LIMIT:
                index.append(key, parent, prior, install=False)
                c.memset(index.plan, 0xA5, len(index.plan))
        # Refuse the 4,097th target before touching any existing slot.
        if i == LIMIT:
            index.append(key, parent, prior, refuse=True)
            break
        cost = index.append(key, parent, prior)
        totals = [x + y for x, y in zip(totals, cost)]
        peak = max(peak, cost[3])
        # Snapshot the previous writer ceiling independently of the final result.
        if i == 1023:
            print(name, 1024, "duplicate/parent/merge/moves", totals, "peak", peak)
    # Check every historical hit against a full reverse scan once all merges finish.
    hits = [0, 0]
    rebuilt = Index(lib, sizes)
    # Rebuild a fresh native index solely from the stationary chronological keys.
    for i, key in enumerate(keys[:LIMIT]):
        hits = [x + y for x, y in zip(hits, index.query(key, i))]
        prior = (i - 1) // 2 if i else 0
        parent = index.targets[97*prior:97*prior+32] if i else bytes(32)
        rebuilt.append(index.targets[97*i:97*i+32], parent, prior)
    require(bytes(rebuilt.runs) == bytes(index.runs) and bytes(rebuilt.targets) == bytes(index.targets),
            "native rebuild differs")
    rebuilt.verify(keys, (0, b"", b""))
    print(name, LIMIT, "duplicate/parent/merge/moves", totals, "peak", peak,
          "prefix probes runs/linear", queries, "final hits runs/linear", hits)


def main():
    """Compile the isolated experiment outside normal builds and without a timer."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), "-O" + args.level, Path(__file__).with_suffix(".xlls"))
        sizes = bind(lib)
        print("runs/plan/cost/target/location/stream", list(sizes))
        keys = [digest(i.to_bytes(8, "little")) for i in range(LIMIT + 1)]
        shared = [i.to_bytes(32, "big") for i in range(LIMIT + 1)]
        random.Random(639).shuffle(shared)
        # Each stream starts empty and has distinct complete keys.
        for name, order in (("sorted", sorted(keys)), ("reverse", sorted(keys, reverse=True)),
                            ("random", keys), ("shared", shared)):
            exercise(lib, sizes, name, order)


# Only the explicit offline driver builds a probe.
if __name__ == "__main__":
    main()
