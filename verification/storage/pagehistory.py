#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare complete page images with SQLite checkpoint replay on identical targets."""

import argparse
from collections import Counter
from contextlib import closing
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import random
import resource
import sqlite3
import struct
import sys
import tempfile
from time import perf_counter_ns

from checkpoint import BUILD, fetch, latency, restore, writer, written
from packing import PAGE, tree
from pagecost import bridge, flat, indexed, words
from pages import native, records
from payload import natural, sweep, traces, transitions, verify

# Experimental benchmark envelope only. Directory counts accompany each root.
HEADER = struct.Struct("<32sQQQ")


def groups(rows, expected):
    """Rebuild exact native input capacities and group keys outside the timer."""
    root, nodes = tree(rows)
    # Never measure a transition that differs from its pinned commitment.
    if root != expected:
        raise ValueError("unexpected group oracle root")
    return {record[:32]: record for record in records(nodes)}


def packed(records):
    """Count complete pages in depth and prefix order, excluding retired groups."""
    pages = free = 0
    # The input dictionary preserves the independent model's traversal order.
    for raw in records:
        # Start a new page before the first record or after exhausted space.
        if len(raw) > free:
            pages += 1
            free = PAGE
        free -= len(raw)
    return pages * PAGE


def account(previous, current, old, rows, totals):
    """Separate modeled group replacements, external records and retirements."""
    changed = [v for k, v in current.items() if previous.get(k) != v]
    totals["changed_groups"] += len(changed)
    totals["retired_groups"] += len(previous.keys() - current.keys())
    totals["changed_group_bytes"] += sum(map(len, changed))
    totals["changed_packed_bytes"] += packed(changed)
    # A formerly external value can be removed or become embedded.
    for key, value in old.items():
        # Count retirements separately from any replacement traffic.
        if len(value) > 32 and len(rows.get(key, b"")) <= 32:
            totals["retired_external"] += 1
    # Compare complete values to include changes without changing the length.
    for key, value in rows.items():
        # External records include both key and natural length.
        if len(value) > 32 and value != old.get(key):
            totals["changed_external_bytes"] += 31 + len(natural(len(value))) + len(value)


def build(codec, rows, root, current, timings, totals):
    """Time the native checked full rebuild with preallocated exact capacities."""
    entries = verify.array(sorted(rows.items()))
    count = len(current)
    scratch = words(count * codec.rx_group_size())
    order = (c.c_uint64 * max(len(entries), count))()
    pages = c.create_string_buffer(packed(current.values()))
    lengths = [len(v) for v in rows.values() if len(v) > 32]
    external = c.create_string_buffer(sum(31 + len(natural(n)) + n for n in lengths))
    start = perf_counter_ns()
    ok = codec.rx_page_build(entries, len(entries), root, scratch, count, order, len(order),
                             pages, len(pages), external, len(external))
    timings.append(perf_counter_ns() - start)
    # Both image streams must exactly fill their predicted capacities.
    if not ok:
        raise ValueError("failed page build")
    totals.update(full_page_bytes=len(pages), full_external_bytes=len(external))
    return HEADER.pack(root, count, len(lengths), len(pages)) + pages.raw + external.raw


def store(directory, file, stride, adapter, codec):
    """Commit one immutable ordinal per step using the checkpoint benchmark writer."""
    history, commits, builds = [], [], []
    path = bytes(file.resolve()) + bytes(1)
    totals = Counter()
    # The previous state for logical mutation accounting includes genesis.
    for family, (steps, pin) in sweep.FAMILIES.items():
        first = len(history)
        # Only the page arm performs group differencing.
        if codec:
            checks = sweep.manifest(directory, family, steps, pin)
            name = f"traces/{family}/genesis.json"
            genesis = json.loads(traces.checked(directory, name, checks[name]))
            old, root = verify.snapshot(genesis["state"])
            previous = groups(old, root)
        # Every family starts with an independent complete checkpoint.
        for step, (full, delta, _) in enumerate(transitions(directory, family)):
            target = len(history)
            base = first + step - step % stride
            root = full[:32]
            totals["logical_delta_bytes"] += len(delta)
            # Charge complete page images to SQLite, never modeled changed bytes.
            if codec:
                rows = {}
                restore(full, rows, False)
                current = groups(rows, root)
                account(previous, current, old, rows, totals)
                raw = build(codec, rows, root, current, builds, totals)
                old, previous = rows, current
            # The baseline reproduces the checkpoint arm's exact bytes.
            else:
                raw = full if base == target else delta
            totals["stored_bytes"] += len(raw)
            key = target.to_bytes(8, "big")
            start = perf_counter_ns()
            ok = adapter.rx_checkpoint(path, len(path), key, raw, len(raw))
            commits.append(perf_counter_ns() - start)
            # Stop on the first failure, including an uncertain commit or close.
            if not ok:
                raise RuntimeError(f"failed to persist target {target}")
            history.append((base, root, sha256(raw).digest()))
    return history, dict(totals=totals, commit_ns=latency(commits),
                         checked_build_ns=latency(builds) if builds else None)


def reopen(db, history, codec, lib):
    """Time one read-only session after a byte-for-byte preflight of every record."""
    order = list(range(len(history)))
    random.Random(550).shuffle(order)
    # Check every complete payload once before the warm shuffled reads.
    for i, (_, _, expected) in enumerate(history):
        # The private temporary file has no other writers.
        if sha256(fetch(db, i)).digest() != expected:
            raise ValueError(f"target {i}: stored bytes changed")
    reads, admission = [], []
    total = deltas = 0
    # Hold a single target at a time and include native admission in both arms.
    for target in order:
        base, expected, _ = history[target]
        identity = target.to_bytes(32, "big")
        start = perf_counter_ns()
        # The complete page arm reads both buffers from a single ordinal.
        if codec:
            raw = fetch(db, target)
            total += len(raw)
            root, count, long_count, size = HEADER.unpack_from(raw)
            # Counts must be physically possible even before native admission.
            if root != expected or size > len(raw) - HEADER.size or size % PAGE:
                raise ValueError("invalid page envelope")
            pages = raw[HEADER.size:HEADER.size+size]
            values = raw[HEADER.size+size:]
            # The shortest group and external record bound scratch allocation.
            if count > size // 128 or long_count > len(values) // 65:
                raise ValueError("invalid directory sizes")
            handle = indexed(lib, codec, identity, root, count, long_count, pages, values)
        # Reconstruct the same historical target from a complete map and edits.
        else:
            rows = {}
            deltas += target - base
            # Reapply only this family's history from its nearest checkpoint.
            for index in range(base, target + 1):
                raw = fetch(db, index)
                total += len(raw)
                root = restore(raw, rows, index != base)
            # Verify the selected target independently of the stored bytes.
            if root != expected:
                raise ValueError("checkpoint root mismatch")
            handle = flat(lib, identity, expected, sorted(rows.items()))
        fetched = perf_counter_ns()
        with handle:
            ready = perf_counter_ns()
        reads.append(ready - start)
        admission.append(ready - fetched)
    return dict(ready_ns=latency(reads), admission_ns=latency(admission),
                payload_bytes_read=total, replayed_deltas=deltas)


def run(directory, stride, level):
    """Measure a single arm in an isolated temporary database."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        out = Path(tmp)
        file = out / "history.db"
        # Compile each bridge separately before sampling writer traffic.
        for name in ("adapter", "handles", "codec"):
            (out / name).mkdir()
        lib = bridge(out / "handles", level)
        adapter = writer(out / "adapter")
        codec = native(out / "codec", level) if stride is None else None
        before = written()
        history, result = store(directory, file, stride or 1, adapter, codec)
        after = written()
        writes = None
        # Do not present unavailable counters as measured zero writes.
        if before is not None and after is not None and after >= before:
            writes = after - before
        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
            result.update(reopen(db, history, codec, lib))
        return dict(arm="pages" if codec else "flat", stride=stride, level=level,
                    targets=len(history), file_bytes=file.stat().st_size,
                    process_write_bytes=writes, platform=sys.platform,
                    peak_rss_native_units=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    reader_sqlite=sqlite3.sqlite_version, **result)


# Use one arm per process so full-map parsing does not alias a retained reader.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pages", action="store_true")
    mode.add_argument("--stride", type=int)
    args = parser.parse_args()
    # Full-map stride one and positive checkpoint intervals are valid.
    if args.stride is not None and args.stride < 1:
        parser.error("--stride must be positive")
    print(json.dumps(run(args.directory, args.stride, "-O" + args.level), sort_keys=True))
