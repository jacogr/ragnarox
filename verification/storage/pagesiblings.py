#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure live independent grouped images for a parent and two children."""

import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from checkpoint import BUILD, restore
from pagecost import PATH_BYTES, bridge, indexed
from pages import image, native, records, reference_path
from payload import natural, sweep, traces, transitions, verify


@contextmanager
def pin(lib, codec, label, rows, expected, key, totals):
    """Own a separate image, then poison both streams immediately after release."""
    root, nodes, items, count, pages, external = image(codec, label, rows, expected)
    n = sum(len(v) > 32 for _, v in items)
    identity = sha256(label.encode()).digest()
    size = len(pages) + len(external) + lib.rx_index_size()
    size += count * codec.rx_link_size() + n * c.sizeof(verify.Entry)
    path = reference_path(nodes, key)
    value = rows.get(key, b"")
    with indexed(lib, codec, identity, root, count, n, pages, external) as handle:
        def check():
            """Compare the complete value and exact raw path through this pin."""
            buf = c.create_string_buffer(PATH_BYTES)
            length, visits = c.c_uint64(), c.c_uint64()
            # A missing key differs from an empty payload.
            if not lib.rx_index_matches(handle, key, key in rows, value, len(value)):
                raise ValueError(f"{label}: borrowed value mismatch")
            # Verify path bytes from the same live image.
            if not lib.rx_index_batch(handle, key, 1, True, buf, c.byref(length), c.byref(visits)):
                raise ValueError(f"{label}: path failed")
            # Include divergent leaves and absent children in the comparison.
            if length.value * 64 != len(path) or buf.raw[:len(path)] != path:
                raise ValueError(f"{label}: path mismatch")
            totals["checks"] += 1

        yield check, size, set(records(nodes))
    c.memset(pages, 0x55, len(pages))
    c.memset(external, 0x55, len(external))


def compare(lib, codec, label, before, prior, after, root, step, totals):
    """Alternate the surviving child and compare exact sibling record overlap."""
    changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    seed = sha256(label.encode()).digest()
    key = changed[0] if changed else seed[:31]
    value = seed + bytes(step % 2)
    # Keep the alternate edit distinct even for equal-length values.
    while value in (before.get(key), after.get(key)):
        value += b"x"
    other = dict(before)
    other[key] = value
    children = [(label + "/posterior", after, root), (label + "/alternate", other, None)]
    first, second = children[::1 if step % 2 else -1]
    with pin(lib, codec, *first, key, totals) as (keep, a, left):
        with pin(lib, codec, label + "/parent", before, prior, key, totals) as (parent, p, _):
            with pin(lib, codec, *second, key, totals) as (drop, b, right):
                parent()
                keep()
                drop()
                totals["peak_live_bytes"] = max(totals["peak_live_bytes"], p + a + b)
                totals["sibling_bytes"] += a + b
                totals["alternate_bytes"] += b if step % 2 else a
                totals["shared_group_bytes"] += sum(map(len, left & right))
                # Sharing requires both the same key and the same external bytes.
                for k, v in after.items():
                    # Embedded values are already counted in group records.
                    if len(v) > 32 and other.get(k) == v:
                        totals["shared_external_bytes"] += 31 + len(natural(len(v))) + len(v)
            parent()
            keep()
        keep()
    totals["pairs"] += 1


def run(directory, level):
    """Check all pinned posteriors against independent single-edit siblings."""
    totals = Counter()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        out = Path(tmp)
        (out / "codec").mkdir()
        codec = native(out / "codec", level)
        lib = bridge(out, level)
        ptr = c.c_void_p
        lib.rx_index_matches.argtypes = [ptr, ptr, c.c_bool, ptr, c.c_uint64]
        lib.rx_index_matches.restype = c.c_bool
        # Start each family from its authenticated genesis.
        for family, (steps, pin_hash) in sweep.FAMILIES.items():
            checks = sweep.manifest(directory, family, steps, pin_hash)
            name = f"traces/{family}/genesis.json"
            genesis = json.loads(traces.checked(directory, name, checks[name]))
            before, prior = verify.snapshot(genesis["state"])
            # The independent trace reader verifies the complete parent chain.
            for step, (full, _, _) in enumerate(transitions(directory, family), 1):
                after = {}
                root = restore(full, after, False)
                compare(lib, codec, f"{family}/{step}", before, prior, after, root, step, totals)
                before, prior = after, root
    return dict(level=level, **totals)


# Keep this corpus exercise outside the bounded test suite.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    args = parser.parse_args()
    print(json.dumps(run(args.directory, "-O" + args.level), sort_keys=True))
