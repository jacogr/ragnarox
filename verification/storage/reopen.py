#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare resident and bounded native snapshots on identical committed logs."""

import argparse
from collections import defaultdict
import ctypes as c
from hashlib import blake2b
import json
import os
from pathlib import Path
import random
import resource
import subprocess
import sys
import tempfile
from time import perf_counter_ns

from admission import BUILD, PROFILE, bridge, latency, load, opened, prepare, transaction


def reader(out, level):
    """Compile both readers and the common snapshot operation."""
    lib = bridge(out, level, Path(__file__).with_suffix(".xlls"))
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_location_bytes.restype = lib.rx_pin_bytes.restype = size
    lib.rx_bounded.argtypes = [ptr, ptr, c.c_int, ptr, ptr, size, ptr, size, ptr, size]
    lib.rx_count.argtypes = [ptr, ptr, c.c_bool]
    lib.rx_keys.argtypes = lib.rx_release_pin.argtypes = [ptr]
    lib.rx_keys.restype = lib.rx_count.restype = size
    lib.rx_bounded.restype = lib.rx_release_pin.restype = c.c_bool
    return lib


def persist(source, root, level):
    """Build the immutable input once using the regular native RXB1 writer."""
    manifest = json.loads((source / "records.json").read_text())
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = reader(Path(tmp), level)
        # Bind one distinct log to each signed replay family.
        for family, records in manifest.items():
            db = root / family
            db.mkdir()
            header = load(source / family, 0, records[0])[0]
            identity = os.urandom(32) + blake2b(header, digest_size=32).digest() + PROFILE + bytes(1)
            (db / "identity").write_bytes(identity)
            capacity = sum(sum(sizes) + 2 * sizes[0] + 4096 for sizes, _ in records)
            space = (5 * len(records), capacity)
            with opened(lib, True, True, db, identity, records, defaultdict(list), space=space) as run:
                # Include genesis and every accepted signed transition.
                for i, record in enumerate(records):
                    transaction(lib, run, load(source / family, i, record), False, False)


def measure(lib, root, source, records, bounded, times):
    """Time one verified open, then read the same shuffled history twice."""
    identity = (root / "identity").read_bytes()
    # The host must provide a complete StoreID before crossing the ABI.
    if len(identity) != 97:
        raise ValueError("invalid fixture identity")
    log = (root / "db/log").stat().st_size
    capacity = max(sum(sizes) + 2 * sizes[0] + 4096 for sizes, _ in records)
    count = 5 * len(records)
    stride = lib.rx_location_bytes() if bounded else lib.rx_row_size()
    run = c.create_string_buffer(lib.rx_run_size())
    pin = c.create_string_buffer(lib.rx_pin_bytes() if bounded else 0)
    rows = c.create_string_buffer(count * stride)
    keys = c.create_string_buffer(33 * count if bounded else 0)
    scratch = c.create_string_buffer(capacity if bounded else log)
    parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    # The temporary parent descriptor is separate from all log handles.
    try:
        start = perf_counter_ns()
        # The bounded reader owns only locations, digests and key bytes after replay.
        if bounded:
            ok = lib.rx_bounded(run, pin, parent, identity, rows, count, keys, len(keys), scratch, len(scratch))
        # The resident session retains all committed log bytes through close.
        else:
            ok = lib.rx_open(run, True, False, parent, None, 0, identity, rows, count, scratch, log)
        elapsed = perf_counter_ns() - start
        # A failed recovery cannot contribute an abbreviated sample.
        if not ok:
            raise ValueError("reopen failed")
        times["open"].append(elapsed)
        # Include the exact allocated handles in both retention estimates.
        try:
            used = lib.rx_count(run, pin, bounded)
            handles = len(run) + len(pin)
            retained = handles + used * stride + (lib.rx_keys(pin) if bounded else log)
            allocated = handles + len(rows) + len(keys) + (0 if bounded else log)
            transient = len(scratch) if bounded else 0
            # Prove no subsequent fetch depends on the replay workspace.
            if bounded:
                c.memset(scratch, 0x55, len(scratch))
                del scratch
            order = list(range(len(records)))
            random.Random(550).shuffle(order)
            # Repeat identical requests to separate steady reads from first access.
            for phase in ("first", "steady"):
                total = 0
                # Both passes include the genesis snapshot and every retained child.
                for index in order:
                    parts = load(source, index, records[index])
                    sample = transaction(lib, run, parts, False, True)
                    times[phase].append(sample)
                    total += sample
                # Combined cost is a per-family sum, excluding host preparation.
                if phase == "first":
                    times["open_and_first"].append(elapsed + total)
        # Close the active reader even after a mismatched snapshot.
        finally:
            closed = lib.rx_release_pin(pin) if bounded else lib.rx_close(run)
            # A failed release also invalidates the run.
            if not closed:
                raise RuntimeError("close failed")
    # Release the parent independently of reader recovery.
    finally:
        os.close(parent)
    return dict(log=log, retained=retained, allocated=allocated, scratch=transient, operations=used)


def worker(source, root, level, arm):
    """Keep the original writer's allocations out of reader peak RSS."""
    manifest = json.loads((source / "records.json").read_text())
    times = defaultdict(list)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = reader(Path(tmp), level)
        stats = {f: measure(lib, root / f, source / f, records, arm == "bounded", times)
                 for f, records in manifest.items()}
    timings = {k: dict(total=sum(v), count=len(v), **latency(v)) for k, v in times.items()}
    peak = {k: max(f[k] for f in stats.values()) for k in ("allocated", "retained", "scratch")}
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(arm=arm, level=level, families=stats, peak_bytes=peak, timings_ns=timings,
                peak_rss_bytes=rss if sys.platform == "darwin" else rss * 1024)


def pairs(source, root, level):
    """Alternate reader order across two pairs on one immutable corpus."""
    persist(source, root, level)
    # Every reader runs independently and aborts on the first failure.
    for arm in ("resident", "bounded", "bounded", "resident"):
        subprocess.run([sys.executable, "-B", __file__, source, "--level", level[-1],
                        "--worker", arm, str(root)], check=True)


# Keep real signed replay and filesystem measurements outside CI.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--worker", nargs=2)
    args = parser.parse_args()
    level = "-O" + args.level
    # Spawned readers consume only fixtures prepared by the driver.
    if args.worker:
        arm, root = args.worker
        print(json.dumps(worker(args.directory, Path(root), level, arm), sort_keys=True), flush=True)
    # Derive the admitted signed corpus once before creating any stores.
    else:
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            capture = Path(tmp) / "capture"
            capture.mkdir()
            prepare(capture, args.directory, level, False)
            pairs(capture, Path(tmp), level)
