#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare checkpoint intervals on the pinned Tiny payloads, outside CI."""

import argparse
from contextlib import closing
import ctypes as c
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import resource
import sys
import tempfile
from time import perf_counter_ns

from payload import natural, sweep, transitions, verify

HERE = Path(__file__).resolve().parent
BUILD = verify.ROOT / "build"


def written():
    """Sample process-attributed storage writes, returning None when unavailable."""
    # Linux accounts bytes sent to the storage layer separately from write calls.
    if sys.platform == "linux":
        # Read the current process's cumulative write_bytes counter for the store phase.
        try:
            counters = dict(line.split(": ") for line in Path("/proc/self/io").read_text().splitlines())
            return int(counters["write_bytes"])
        # Restricted /proc or a missing or malformed field must not look like a measured zero.
        except (OSError, KeyError, ValueError):
            return None
    # Darwin sys/resource.h rusage_info_v2 ends in the two disk I/O counters.
    if sys.platform == "darwin":
        class Usage(c.Structure):
            """UUID, ten process fields, six child fields, bytes read and written."""
            _fields_ = [("uuid", c.c_uint8 * 16), ("process", c.c_uint64 * 10),
                        ("children", c.c_uint64 * 6), ("read", c.c_uint64), ("written", c.c_uint64)]

        usage = Usage()
        sample = c.CDLL(None).proc_pid_rusage
        sample.argtypes = [c.c_int, c.c_int, c.POINTER(Usage)]
        sample.restype = c.c_int
        # RUSAGE_INFO_V2 is the fixed ABI version matching Usage.
        if sample(os.getpid(), 2, c.byref(usage)) == 0:
            return usage.written
    return None


def restore(raw, rows, delta):
    """Apply one locally generated payload to a fresh or reconstructed map."""
    pos = 0

    def take(n):
        """Read an exact byte span without accepting truncated slices."""
        nonlocal pos
        # Reject a declared size beyond the supplied payload.
        if n > len(raw) - pos:
            raise ValueError("truncated payload")
        pos += n
        return raw[pos-n:pos]

    def length():
        """Decode Appendix C natural lengths and require minimal encoding."""
        start = pos
        first = take(1)[0]
        width = 8 - (255 - first).bit_length()
        high = (first & (127 >> width)) << (8 * width)
        value = high | int.from_bytes(take(width), "little")
        # Reject alternate encodings that would change the measured size.
        if natural(value) != raw[start:pos]:
            raise ValueError("noncanonical length")
        return value

    root = take(32)
    seen = set()
    # Full maps preserve fixture order. Replacements can overwrite existing keys.
    for _ in range(length()):
        key = take(31)
        # Repeated keys inside a payload would collapse in a dictionary.
        if key in seen:
            raise ValueError("duplicate put")
        seen.add(key)
        rows[key] = take(length())
    # Only change payloads have a separate deletion list.
    if delta:
        # Every deletion must be disjoint from puts and present before this step.
        for _ in range(length()):
            key = take(31)
            # Reject conflicting edits, absent deletes and repeated deletes.
            if key in seen or key not in rows:
                raise ValueError("invalid delete")
            del rows[key]
    # Require the caller's checkpoint classification to consume all bytes.
    if pos != len(raw):
        raise ValueError("trailing bytes")
    return root


def writer(out):
    """Use the repository's pinned SQLite object and native adapter."""
    lib = verify.build_library(out, HERE / "checkpoint.xlls", [],
                               libraries=(BUILD / "storage/sqlite3.o",))
    lib.rx_checkpoint.argtypes = [c.c_void_p, c.c_uint64, c.c_void_p, c.c_void_p, c.c_uint64]
    lib.rx_checkpoint.restype = c.c_bool
    return lib


def store(directory, stride, file, lib):
    """Write all trace families, resetting the checkpoint schedule at each genesis."""
    path = bytes(file.resolve()) + bytes(1)
    records, timings = [], []
    total = 0
    # Keep one ordinal namespace but forbid replay across families.
    for family in sweep.FAMILIES:
        first = len(records)
        # Step one is the first checkpoint. Genesis is outside the measurement.
        for step, (full, delta, _) in enumerate(transitions(directory, family)):
            base = first + step - step % stride
            index = len(records)
            raw = full if index == base else delta
            key = index.to_bytes(8, "big")
            start = perf_counter_ns()
            ok = lib.rx_checkpoint(path, len(path), key, raw, len(raw))
            timings.append(perf_counter_ns() - start)
            # Do not retry failed or uncertain commits in a benchmark.
            if not ok:
                raise RuntimeError(f"{family}/{step+1}: commit failed")
            total += len(raw)
            records.append((base, full[:32], sha256(raw).digest()))
    return records, timings, total


def fetch(db, index):
    """Look up one ordinal on the reopened read-only connection."""
    result = db.execute("SELECT v FROM rx WHERE k=?", (index.to_bytes(8, "big"),)).fetchone()
    # Missing history is a failure even when a newer checkpoint exists.
    if result is None:
        raise ValueError(f"missing ordinal {index}")
    return result[0]


def latency(values):
    """Return nearest-rank median and p95 in nanoseconds."""
    ordered = sorted(values)
    return {f"p{p}": ordered[(p * len(ordered) - 1) // 100] for p in (50, 95)}


def replay(db, records, trie):
    """Shuffle exact targets and compare all reconstructed roots to pinned JSON."""
    order = list(range(len(records)))
    random.Random(550).shuffle(order)
    reads, verified = [], []
    total = steps = 0
    # Check every stored payload byte outside the timed reads.
    for index, (_, _, expected) in enumerate(records):
        # A bad record must fail even if overwritten during reconstruction.
        if sha256(fetch(db, index)).digest() != expected:
            raise ValueError(f"ordinal {index}: payload changed")
    # Use the same target permutation for all intervals.
    for target in order:
        base, expected_root, _ = records[target]
        steps += target - base
        start = perf_counter_ns()
        rows = {}
        # Reconstruct each requested state independently from its checkpoint.
        for index in range(base, target + 1):
            raw = fetch(db, index)
            total += len(raw)
            root = restore(raw, rows, index != base)
        reads.append(perf_counter_ns() - start)
        # Bind the embedded root to the authenticated target before rebuilding.
        if root != expected_root:
            raise ValueError(f"ordinal {target}: wrong target")
        verify.rebuild(trie, target, (rows, expected_root), verbose=False)
        verified.append(perf_counter_ns() - start)
    return dict(replayed_deltas=steps, payload_bytes_read=total,
                read_ns=latency(reads), read_with_root_ns=latency(verified))


def run(directory, stride):
    """Use a fresh private destination and leave existing node databases untouched."""
    import sqlite3

    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        out = Path(tmp)
        file = out / "checkpoint.db"
        trie_dir = out / "trie"
        trie_dir.mkdir()
        trie = verify.compile_bridge(trie_dir)
        adapter = writer(out)
        start = written()
        records, times, total = store(directory, stride, file, adapter)
        end = written()
        writes = None
        # Distinguish missing or reset counters from a measured zero.
        if start is not None and end is not None and end >= start:
            writes = end - start
        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
            result = replay(db, records, trie)
        usage = resource.getrusage(resource.RUSAGE_SELF)
        return dict(stride=stride, targets=len(records), payload_bytes=total,
                    file_bytes=file.stat().st_size, process_write_bytes=writes, commit_ns=latency(times),
                    reader_sqlite=sqlite3.sqlite_version, platform=sys.platform,
                    peak_rss_native_units=usage.ru_maxrss, **result)


# Run one interval per process to isolate high-water memory measurements.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--stride", required=True, type=int)
    args = parser.parse_args()
    # Every family must have a finite positive checkpoint period.
    if args.stride < 1:
        parser.error("--stride must be positive")
    print(json.dumps(run(args.directory, args.stride), sort_keys=True))
