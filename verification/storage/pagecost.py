#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Matched resident reads on a pinned flat view and grouped image."""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import tempfile
from time import perf_counter_ns

from checkpoint import BUILD, latency
from packing import PAGE
from pages import HERE, image, native, records, reference_path
from payload import sweep, traces, verify

PATH_BYTES = 249 * 64


def bridge(out, level, source=HERE / "pagecost.xlls"):
    """Bind the two opaque handles and their matched batch operations."""
    lib = verify.build_library(out, source, [], level=level)
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_index_size.restype = lib.rx_view_size.restype = size
    lib.rx_view_open.argtypes = [ptr, ptr, ptr, ptr, size, ptr]
    lib.rx_index_open.argtypes = [ptr, ptr, ptr, ptr, size, ptr, size, ptr, size, ptr, size]
    lib.rx_view_open.restype = lib.rx_index_open.restype = c.c_bool
    lib.rx_view_batch.argtypes = [ptr, ptr, size, c.c_bool, ptr, ptr]
    lib.rx_index_batch.argtypes = lib.rx_view_batch.argtypes + [ptr]
    lib.rx_view_batch.restype = lib.rx_index_batch.restype = c.c_bool
    lib.rx_view_release.argtypes = lib.rx_index_release.argtypes = [ptr]
    lib.rx_view_release.restype = lib.rx_index_release.restype = None
    return lib


def words(size):
    """Round opaque storage up to a whole number of aligned machine words."""
    return (c.c_uint64 * ((size + 7) // 8))()


@contextmanager
def indexed(lib, codec, identity, root, count, long_count, pages, external):
    """Keep immutable streams and both directories pinned for the timed reads."""
    index = words(lib.rx_index_size())
    links = words(count * codec.rx_link_size())
    values = (verify.Entry * long_count)()
    # Admit only fully checked images.
    if not lib.rx_index_open(index, identity, root, links, count, values, long_count,
                             pages, len(pages), external, len(external)):
        raise ValueError("grouped open failed")
    # Release the handle before the borrowed arrays leave scope.
    try:
        yield index
    finally:
        lib.rx_index_release(index)


@contextmanager
def flat(lib, identity, root, items):
    """Pin sorted reference entries and their values for identical requests."""
    view = words(lib.rx_view_size())
    entries = verify.array(items)
    order = (c.c_uint64 * len(items))()
    # Independently recompute the flat root before the batch.
    if not lib.rx_view_open(view, identity, root, entries, len(items), order):
        raise ValueError("flat open failed")
    # Release even if a comparison detects a mismatch.
    try:
        yield view
    finally:
        lib.rx_view_release(view)


def samples(items, seed, pairs):
    """Choose deterministic hits with replacement and matching missing keys."""
    occupied = {k for k, _ in items}
    keys = []
    # Pair a sampled resident key with a verified absent key.
    for i in range(pairs):
        digest = sha256(seed + i.to_bytes(4, "big")).digest()
        keys.append(items[int.from_bytes(digest, "big") % len(items)][0])
        # Do not silently classify a hash collision as absence.
        while digest[:31] in occupied:
            digest = sha256(digest).digest()
        keys.append(digest[:31])
    return keys


def expected_visits(nodes, keys, paths):
    """Count distinct pages from independently packed prefixes on each path."""
    offsets = {}
    at = 0
    # Repack whole reference records in canonical order.
    for raw in records(nodes):
        slack = -at % PAGE
        # A group cannot straddle a page boundary.
        if 0 < slack < len(raw):
            at += slack
        depth = raw[31]
        offsets[depth, int.from_bytes(raw[:31], "big") >> (248 - depth)] = at // PAGE
        at += len(raw)
    visits = []
    # Only groups with at least one node on the path were visited.
    for key, path in zip(keys, paths):
        bits = int.from_bytes(key, "big")
        pages = {offsets[d, bits >> (248 - d)] for d in range(0, len(path) // 64, 4)}
        visits.append(len(pages))
    return visits


def batches(lib, view, index, keys, rows, nodes, reverse, times, totals):
    """Measure native requests only and validate all returned data afterwards."""
    count = len(keys)
    vector = b"".join(keys)
    result = c.create_string_buffer(PATH_BYTES * count)
    sizes = (c.c_uint64 * count)()
    touched = (c.c_uint64 * count)()
    lengths = [len(rows[k]) if k in rows else 2**64 - 1 for k in keys]
    paths = [reference_path(nodes, key) for key in keys]
    visits = expected_visits(nodes, keys, paths)
    # Use a larger point batch than path batch to reduce timer overhead.
    for proof in (False, True):
        label = "path" if proof else "point"
        n = count if proof else count * 16
        selected = vector if proof else vector * 16
        output = sizes if proof else (c.c_uint64 * n)()
        pages = touched if proof else (c.c_uint64 * n)()
        # Alternate the first implementation across targets.
        for grouped in (reverse, not reverse):
            name = "grouped" if grouped else "flat"
            call = lib.rx_index_batch if grouped else lib.rx_view_batch
            args = (index if grouped else view, selected, n, proof, result, output)
            # Only the grouped index reports logical page visits.
            if grouped:
                args += (pages,)
            # Start each measurement with independent sentinel output.
            c.memset(output, 0x55, c.sizeof(output))
            c.memset(result, 0x55, len(result))
            start = perf_counter_ns()
            ok = call(*args)
            elapsed = perf_counter_ns() - start
            # A failed operation invalidates the run.
            if not ok:
                raise ValueError(f"{name} {label} failed")
            times[name + "_" + label].append(elapsed / n)
            # Verify paths outside the timed interval, including divergent leaves.
            if proof:
                raw = result.raw
                # Every key has its own full-capacity destination.
                for i, expected in enumerate(paths):
                    at = i * PATH_BYTES
                    # Compare exact lengths as well as all returned node bytes.
                    if output[i] * 64 != len(expected) or raw[at:at+len(expected)] != expected:
                        raise ValueError(f"{name} path mismatch")
            # Point lengths use a distinct sentinel for missing keys.
            elif list(output) != lengths * 16:
                raise ValueError(f"{name} point mismatch")
            # Count visits once per request, including repeated point probes.
            if grouped:
                # Verify every count outside timing, including repeated point probes.
                if list(pages) != visits * (1 if proof else 16):
                    raise ValueError(f"{name} {label} page count mismatch")
                totals[label + "_requests"] += n
                totals[label + "_pages"] += sum(pages)


def reject_bad_counts(codec, lib):
    """Inject one bad counter after a successful native call in each mode."""
    key = bytes(31)
    rows = {key: b"present"}
    root, nodes, items, count, pages, values = image(codec, "counter", rows)
    identity = sha256(b"counter").digest()

    class Fault:
        """Forward native calls and corrupt just one reported visit."""

        rx_view_batch = staticmethod(lib.rx_view_batch)

        @staticmethod
        def rx_index_batch(index, keys, n, proof, result, sizes, visits):
            """Preserve native results except for the selected visit count."""
            ok = lib.rx_index_batch(index, keys, n, proof, result, sizes, visits)
            # Inject after the native call so its initialization cannot hide the error.
            if ok and proof == selected:
                visits[0] = 0
            return ok

    with flat(lib, identity, root, items) as view:
        with indexed(lib, codec, identity, root, count, 0, pages, values) as index:
            # Exercise the repeated point vector and single path vector independently.
            for selected in (False, True):
                label = "path" if selected else "point"
                # Require the specific count error rather than any failed call.
                try:
                    batches(Fault, view, index, [key], rows, nodes, False, defaultdict(list), Counter())
                # Only a mismatch in the intended operation proves detection.
                except ValueError as error:
                    # Propagate unrelated verification failures.
                    if str(error) != f"grouped {label} page count mismatch":
                        raise
                # A normal return means the altered counter went unchecked.
                else:
                    raise ValueError(f"accepted incorrect {label} page count")


def measure(directory, codec, lib):
    """Time one matched pair of batches for every authenticated posterior."""
    reject_bad_counts(codec, lib)
    times = defaultdict(list)
    totals = Counter()
    # Keep trace family order fixed while alternating implementations per target.
    for family, (steps, pin) in sweep.FAMILIES.items():
        checks = sweep.manifest(directory, family, steps, pin)
        # Match the 1,000 non-genesis targets in the checkpoint experiment.
        for step in range(1, steps + 1):
            path = f"traces/{family}/{step:08}.json"
            source = json.loads(traces.checked(directory, path, checks[path]))
            rows, expected = verify.snapshot(source["post_state"])
            root, nodes, items, count, pages, values = image(codec, path, rows, expected)
            identity = sha256(path.encode()).digest()
            keys = samples(items, identity, 2)
            long_count = sum(len(v) > 32 for _, v in items)
            with flat(lib, identity, root, items) as view:
                with indexed(lib, codec, identity, root, count, long_count, pages, values) as index:
                    batches(lib, view, index, keys, rows, nodes, bool(step % 2), times, totals)
            totals["targets"] += 1
    return dict(totals=totals, batch_mean_ns={name: latency(v) for name, v in times.items()})


# Keep timed sweeps out of the fast test tree.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", choices=("0", "3"), required=True)
    args = parser.parse_args()
    level = "-O" + args.level
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        out = Path(tmp)
        (out / "codec").mkdir()
        print(json.dumps(measure(args.directory, native(out / "codec", level), bridge(out, level)),
                         sort_keys=True))
