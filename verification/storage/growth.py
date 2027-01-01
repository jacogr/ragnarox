#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare resident and bounded recovery on the same immutable RXD1 fork history."""

import argparse
from collections import defaultdict
import ctypes as c
import json
import os
from pathlib import Path
import random
import resource
import subprocess
import sys
import tempfile
from time import perf_counter_ns, process_time_ns

from incremental import (BUILD, FULL, PROFILE, PathBuffer, Version, bridge, digest, latency,
                         load, opened, plan, require, sweep)
from reopen import pinned, reader

SOURCE = Path(__file__).with_suffix(".xlls")
# One immutable mutation per transaction. Its log header is separate from replay scratch.
HEADER = 213
FRAMING = 1 + 8 + 32 + 8


def capture(directory, _, ref):
    """Load every field from the independently accepted STF capture."""
    family, index, record = ref
    return load(directory / family, index, record)


def combine(source, families, limit):
    """Collapse shared headers only after comparing the complete staged inputs."""
    refs, by_hash = [], {}
    # Insert one branch at a time so the writer must restore earlier fork points.
    for family, records in sorted(families.items()):
        # Each prefix includes its original anchor.
        for index, record in enumerate(records[:limit + 1]):
            ref = family, index, record
            parts = capture(source, index, ref)
            label = digest(parts[4])
            # Compare the exact wire, map, facts and ancestry, including field boundaries.
            if label in by_hash:
                require(capture(source, index, by_hash[label]) == parts, "conflicting signed version")
                continue
            require(index or not refs, "different genesis")
            by_hash[label] = ref
            refs.append(ref)
    return refs


def build(out, level):
    """Use the original RXD1 verifier and the native bounded reader in one image."""
    lib = reader(out, level, bridge, SOURCE)
    lib.rx_receipt.argtypes = [c.c_void_p, c.c_void_p, c.c_bool, c.c_void_p]
    lib.rx_receipt.restype = None
    return lib


def receipt(lib, run, pin=None, bounded=False):
    """Copy the exact native tip instead of trusting a path or a generation number."""
    tip = c.create_string_buffer(HEADER)
    lib.rx_receipt(run, pin, bounded, tip)
    return bytes(tip)


def persist(lib, source, root, refs, full):
    """Create one committed log and send its trusted fixture metadata separately."""
    versions = plan(source, refs, 8, root, capture)
    identity = os.urandom(32) + versions[0].target[:32] + (FULL if full else PROFILE) + bytes(1)
    count = len(versions)
    log = sum(v.size + HEADER + FRAMING for v in versions)
    path = PathBuffer(lib, versions)
    with opened(lib, True, True, root, identity, refs, defaultdict(list), space=(count, log)) as run:
        # Keep the existing branch-switch and publication semantics.
        for i in range(count):
            path.publish(run, i, (root / str(i)).read_bytes())
        tip = receipt(lib, run)
    require((root / "db/log").stat().st_size == log, "wrong committed length")
    targets = [(v.target.hex(), v.path, v.size, v.count, v.edits) for v in versions]
    return json.dumps([identity.hex(), tip.hex(), refs, targets])


def manifest_versions(refs, targets):
    """Validate the shared path manifest before either reader borrows buffers."""
    versions = [Version(bytes.fromhex(t), p, n, rows, edits) for t, p, n, rows, edits in targets]
    require(len(refs) == len(versions) and len(versions) >= 5, "incomplete manifest")
    # Validate all native sizes and path indices before borrowing host buffers.
    for i, v in enumerate(versions):
        require(len(v.target) == 97 and 1 <= len(v.path) <= 8 and v.path[-1] == i, "target layout")
        require(v.target[-1] == len(v.path) - 1 and all(0 <= j <= i for j in v.path), "path layout")
        require(v.size > 0 and min(v.count, v.edits) >= 0, "negative capacity")
    return versions


def read_pass(source, refs, path, run, observer=None):
    """Use one reset policy, target sequence and independent oracle for every reader."""
    versions = path.versions
    # Keep the first target fixed across growth points. Shuffle all remaining versions.
    first = 2 if len(versions) == 5 else 7
    require(first < len(versions), "missing first target")
    order = list(range(len(versions)))
    order.remove(first)
    random.Random(639).shuffle(order)
    samples, cpu, peak = [], 0, 0
    # No reader may consult a cached path or a preloaded oracle map.
    for i in [first, *order]:
        # Optional tracing must leave the original lookup interval intact.
        if observer is not None:
            observer.start()
        start, tick = perf_counter_ns(), process_time_ns()
        path.recover(run, i)
        path.materialize()
        cpu += process_time_ns() - tick
        samples.append(perf_counter_ns() - start)
        peak = max(peak, path.used.value)
        # Collect the trace after stopping the clock, then run the same oracle.
        if observer is not None:
            observer.finish(source, refs, path, i, samples[-1])
        # Ordinary growth workers need no instrumentation.
        else:
            path.verify(capture(source, i, refs[i]))
    path_buffers = sum(c.sizeof(x) for x in (path.path, path.cells, path.storage, path.edits, path.rows,
                                             path.wire, path.used))
    return dict(lookup_ns=samples[0], first_hash=versions[first].target[:32].hex(), read_ns=sum(samples), read_cpu_ns=cpu,
                latency_ns=latency(samples), path_buffers=path_buffers, path_records=len(path.storage),
                peak_cells=peak, row_reads=sum(len(v.path) for v in versions))


def worker(source, root, level, arm):
    """Isolate reader RSS from publication and verify every shuffled lookup."""
    identity, tip, refs, targets = json.load(sys.stdin)
    versions = manifest_versions(refs, targets)
    log = sum(v.size + HEADER + FRAMING for v in versions)
    scratch = max(v.size for v in versions) + FRAMING
    bounded = arm == "bounded"
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = build(Path(tmp), level)
        path = PathBuffer(lib, versions)
        with pinned(lib, root, bytes.fromhex(identity), log, len(refs), 32, scratch, bounded) as opened_run:
            run, pin, elapsed, recovery_cpu, stats = opened_run
            require(stats["operations"] == len(refs), "incomplete index")
            require(receipt(lib, run, pin, bounded).hex() == tip, "wrong admitted generation")
            reads = read_pass(source, refs, path, run)
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return dict(stats, arm=arm, open_ns=elapsed, open_cpu_ns=recovery_cpu,
                    first_ns=elapsed + reads.pop("lookup_ns"), **reads,
                    rss=rss if sys.platform == "darwin" else rss * 1024)


def study(source, level, full, limits):
    """Use the two Full genesis states independently and merge only compatible Tiny forks."""
    families = json.loads((source / "records.json").read_text())
    expected = {"fallback": 5, "ticket": 5} if full else {
        name: steps + 1 for name, (steps, _) in sweep.FAMILIES.items()
    }
    require({k: len(v) for k, v in families.items()} == expected, "wrong or incomplete capture")
    groups = [(name, {name: records}, 4) for name, records in families.items()] if full else [
        ("tiny", families, n) for n in limits
    ]
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = build(Path(tmp), level)
        # Each scale has its own identity and a single log shared across both pairs.
        for name, group, limit in groups:
            with tempfile.TemporaryDirectory(dir=tmp) as folder:
                root = Path(folder)
                refs = combine(source, group, limit)
                transitions = sum(min(len(rows) - 1, limit) for rows in group.values())
                # Tiny has one common anchor and two repeated copies of its shared first step.
                require(len(refs) == 1 + transitions - (0 if full else 2), "unexpected fork geometry")
                manifest = persist(lib, source, root, refs, full)
                # Reverse order in the second pair to expose warm-cache variation.
                for sequence, arm in enumerate(("resident", "bounded", "bounded", "resident"), 1):
                    cmd = [sys.executable, "-B", __file__, source, "--level", level[-1], "--worker", arm, root]
                    output = subprocess.run(cmd, input=manifest, stdout=subprocess.PIPE, text=True, check=True)
                    result = json.loads(output.stdout)
                    result.update(family=name, limit=limit, transitions=transitions, level=level, sequence=sequence)
                    print(json.dumps(result, sort_keys=True), flush=True)


def main():
    """Run after the signed capture step documented for incremental.py."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--limits", type=int, nargs="+", choices=(10, 32, 100, 200), default=[10, 32, 100, 200])
    parser.add_argument("--worker", nargs=2)
    args = parser.parse_args()
    level = "-O" + args.level
    # Workers receive only the immutable manifest over standard input.
    if args.worker:
        arm, root = args.worker
        require(arm in ("bounded", "resident"), "unknown reader")
        print(json.dumps(worker(args.directory, Path(root), level, arm)))
    # Publication occurs in a separate process from every read measurement.
    else:
        study(args.directory, level, args.full, args.limits)


# Never start a panel from an import.
if __name__ == "__main__":
    main()
