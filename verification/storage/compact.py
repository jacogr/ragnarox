#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check independent copy-out retention and live snapshots on signed Full siblings."""

import argparse
from collections import defaultdict
from contextlib import contextmanager
import ctypes as c
from hashlib import blake2b
import json
import os
from pathlib import Path
import tempfile

from admission import BUILD, FULL, bridge, load, opened, restore, transaction
from segments import wrap


def operations(path):
    """Independently decode every operation including shadowed metadata."""
    raw = path.read_bytes()
    pos = 0

    def take(n):
        """Require complete framing in both the source and copied log."""
        nonlocal pos
        pos += n
        # Reject a declared span outside the file.
        if pos > len(raw):
            raise ValueError("truncated operation")
        return raw[pos-n:pos]

    # Walk all generations or the single compacted transaction.
    while pos < len(raw):
        header = take(213)
        end = int.from_bytes(header[109:117], "little")
        # Every operation has two length-delimited byte strings.
        while pos < end:
            take(1)
            key = take(int.from_bytes(take(8), "little"))
            value = take(int.from_bytes(take(8), "little"))
            yield key, value
        # A header cannot point into the middle of a row.
        if pos != end:
            raise ValueError("misaligned extent")


def check(source, dest, hashes):
    """Require exactly two retired extents and preserve every other value."""
    before = list(operations(source))
    after = list(operations(dest))
    expired = {b"\x00\x00" + hashes[1], b"\x00\x01" + hashes[3]}
    expected = [(k, b"" if k in expired else v) for k, v in before]
    # Compare multiplicity and original order within each key.
    if sorted(expected, key=lambda x: x[0]) != sorted(after, key=lambda x: x[0]):
        raise ValueError("changed retained operations")
    # Prove the compacted log really omits both payloads.
    if {k for k, v in after if not v} != expired or dest.stat().st_size >= source.stat().st_size:
        raise ValueError("incorrect physical retention")
    return source.stat().st_size, dest.stat().st_size


@contextmanager
def pinned(lib, src, capacity, count):
    """Hold a separate bounded reader across candidate publication and reopen."""
    reader = c.create_string_buffer(lib.rx_run_size())
    pin = c.create_string_buffer(lib.rx_old_size())
    # Require the exact tip just published by the fixture writer.
    if not lib.rx_old_open(src, reader, pin, c.create_string_buffer(capacity), capacity):
        raise ValueError("pin failed")
    # Keep the borrowed index and key arena live through the last read.
    try:
        wrap(lib, reader, True, capacity, count)
        yield reader
    # Release the old descriptor independently of the source writer.
    finally:
        # Closing the writer must never be needed to release this reader.
        if not lib.rx_old_close(pin):
            raise ValueError("reader close failed")


def exercise(lib, directory, records, src, dst):
    """Keep the original reader live until the replacement passes recovery."""
    parts = [load(directory, i, r) for i, r in enumerate(records)]
    hashes = [blake2b(p[4], digest_size=32).digest() for p in parts]
    maps = [{} for _ in parts]
    roots = [restore(p[1], m, False) for p, m in zip(parts, maps)]
    ids = b"".join(h + root + (roots[parent] if i else bytes(32))
                   for i, (h, root, parent) in enumerate(zip(hashes, roots, [0, 0, 1, 0, 3], strict=True)))
    common = hashes[0] + FULL + bytes(1)
    original, candidate = os.urandom(32) + common, os.urandom(32) + common
    sizes = [sum(lengths) + 2 * lengths[0] + 8192 for lengths, _ in records]
    scratch = max(sizes), max(map(len, maps))
    opts = dict(space=(64, sum(sizes)))
    times = defaultdict(list)
    with opened(lib, True, True, src, original, records, times, **opts) as a:
        wrap(lib, a, True, *scratch)
        # Retain both branches before choosing one hard-finalized head.
        for p in parts:
            transaction(lib, a, p, True, False)
        buffers = [c.create_string_buffer(max(sizes)) for _ in range(5)]
        # Selection precedes the externally frozen retention obligations.
        if not lib.rx_choose(a, *buffers, max(sizes)):
            raise ValueError("fixture selection failed")
        # Exercise the actual selector, high-water mark and vote reservation rows.
        if not lib.rx_safety(a, True):
            raise ValueError("could not prepare safety records")
        with pinned(lib, a, *scratch) as old:
            transaction(lib, old, parts[3], True, True)
            with opened(lib, True, True, dst, candidate, records, times, **opts) as b:
                # Exercise stale pin refusal, publication and duplicate rejection.
                if not lib.rx_compact(a, b, ids):
                    raise ValueError("copy failed")
            with opened(lib, True, False, dst, candidate, records, times, **opts) as b:
                wrap(lib, b, True, *scratch)
                # Repeated requests must observe the old outcomes without any new signing right.
                if not lib.rx_safety(b, False):
                    raise ValueError("safety history changed after pruning")
                # Check surviving anchors, finality and audit evidence.
                for i in (0, 2, 4):
                    transaction(lib, b, parts[i], True, True)
                # Complete snapshots require both independently retained extents.
                for i in (1, 3):
                    # Only a native snapshot refusal is expected.
                    try:
                        transaction(lib, b, parts[i], True, True)
                    # Reject unexpected snapshot errors instead of counting them as retirement.
                    except ValueError as exc:
                        # Any verification mismatch is a distinct failure.
                        if not str(exc).endswith("snapshot failed"):
                            raise
                    # A successful read would expose retired payload bytes.
                    else:
                        raise ValueError("retired snapshot readable")
                    transaction(lib, old, parts[i], True, True)
    return check(src / "db/log", dst / "db/log", hashes)


def run(directory, level):
    """Verify both generated Full fork schedules with fresh native stores."""
    manifest = json.loads((directory / "records.json").read_text())
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level, Path(__file__).with_suffix(".xlls"))
        ptr, size = c.c_void_p, c.c_uint64
        lib.rx_segment_size.restype = size
        lib.rx_segment.argtypes = [ptr, ptr, c.c_bool, ptr, ptr, ptr, size, ptr, ptr, ptr, size]
        lib.rx_segment.restype = None
        lib.rx_old_size.restype = size
        lib.rx_old_open.argtypes = [ptr, ptr, ptr, ptr, size]
        lib.rx_old_close.argtypes = [ptr]
        lib.rx_old_open.restype = lib.rx_old_close.restype = c.c_bool
        lib.rx_choose.argtypes = [ptr] * 6 + [size]
        lib.rx_safety.argtypes = [ptr, c.c_bool]
        lib.rx_safety.restype = c.c_bool
        lib.rx_compact.argtypes = [ptr] * 3
        lib.rx_choose.restype = lib.rx_compact.restype = c.c_bool
        # Keep each candidate physically separate from its source.
        for family, records in manifest.items():
            with tempfile.TemporaryDirectory(dir=BUILD) as src, tempfile.TemporaryDirectory(dir=BUILD) as dst:
                result = exercise(lib, directory / family, records, Path(src), Path(dst))
                print(level, family, result, flush=True)


# Use the two Full schedules generated by admission.prepare.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=["0", "3"])
    args = parser.parse_args()
    run(args.directory, "-O" + args.level)
