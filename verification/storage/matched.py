#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Matched signed-block and posterior payload transactions on two real stores."""

import argparse
from collections import defaultdict
from contextlib import contextmanager
import ctypes as c
from hashlib import blake2b, sha256
import json
import os
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys
import tempfile
from time import perf_counter_ns

from checkpoint import BUILD, latency, restore, written
from packing import tree
from payload import sweep, traces, transitions, verify

NATIVE_FLAGS = ("-Dstorage_native_only",)
PROFILE = sha256(struct.pack("<IIIQQQQI", 2, 12, 3, 50000000, 1000000000, 10000000, 20000000, 32)).digest()


def library(out, level, source=Path(__file__).with_suffix(".xlls")):
    """Compile both adapters into one bridge using the pinned SQLite object."""
    lib = verify.build_library(out, source, [], level=level,
                               libraries=(BUILD / "storage/sqlite3.o",))
    return bind_library(lib)


def native_library(out, level, source, *, flags=()):
    """Build the journal fixture without importing or linking the SQLite adapter."""
    lib = verify.build_library(out, source, (*NATIVE_FLAGS, *flags), level=level)
    return bind_library(lib)


def expand_native(source, ir, *, compiler=BUILD / "xllc"):
    """Expand the same journal-only fixture before applying verification hooks."""
    subprocess.run([compiler, "expand", source, *NATIVE_FLAGS, "-o", ir], cwd=verify.ROOT, check=True)


def link_native(ir, level):
    """Link a control or instrumented expansion without adapter objects."""
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    image = ir.with_suffix(".so")
    subprocess.run([clang, mode, "-fPIC", level, ir, "-o", image], check=True)
    return image


def bind_library(lib):
    """Bind the same native ABI for fresh builds and reused verification images."""
    size, ptr, flag = c.c_uint64, c.c_void_p, c.c_bool
    lib.rx_run_size.restype = lib.rx_row_size.restype = size
    lib.rx_open.argtypes = [ptr, flag, flag, c.c_int, ptr, size, ptr, ptr, size, ptr, size]
    lib.rx_fetch.argtypes = lib.rx_commit.argtypes = [ptr, ptr, ptr, size, ptr, size]
    lib.rx_close.argtypes = [ptr]
    lib.rx_open.restype = lib.rx_fetch.restype = lib.rx_commit.restype = lib.rx_close.restype = flag
    return lib


def prepare(directory, family, source):
    """Retain the exact signed wire and full posterior after checking both manifests."""
    checks, binaries = traces.authenticate(directory, family)
    name = f"traces/{family}/genesis"
    genesis = json.loads(traces.checked(directory, name + ".json", checks[name + ".json"]))
    raw = traces.checked(directory, name + ".bin", binaries[name + ".bin"])
    header, _, _ = traces.frame(raw, genesis, True)
    identity = os.urandom(32) + blake2b(header, digest_size=32).digest() + PROFILE + bytes(1)
    records = []
    # Source preparation is outside store timings and write accounting.
    for step, (full, _, counts) in enumerate(transitions(directory, family), 1):
        path = f"traces/{family}/{step:08}.bin"
        wire = traces.checked(directory, path, binaries[path])
        block = wire[-len(full)-counts["blocks"]:-len(full)]
        key = step.to_bytes(8, "big")
        keys = b"B" + key + b"S" + key
        file = source / str(step)
        file.write_bytes(block + full)
        records.append((keys, file, len(block), len(full), sha256(block + full).digest(), full[:32]))
    return identity, records


@contextmanager
def opened(lib, native, create, directory, identity, records, times, *, space=None):
    """Hold one session per phase and time recovery separately from scratch allocation."""
    path = bytes(directory / "rx.db") + bytes(1)
    run = c.create_string_buffer(lib.rx_run_size())
    # RXB1 admission requires extra catalog, link, time and index space.
    if space is None:
        count = 2 * len(records)
        capacity = sum(n + m + 213 + 52 for _, _, n, m, _, _ in records)
    # A caller with a different logical workload supplies its own upper bounds.
    else:
        count, capacity = space
    rows = c.create_string_buffer(count * lib.rx_row_size() if native else 0)
    buffer = c.create_string_buffer(capacity if native else 0)
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    # Close the parent after every success or failure.
    try:
        start = perf_counter_ns()
        ok = lib.rx_open(run, native, create, parent, path, len(path), identity, rows, count, buffer, len(buffer))
        times["create" if create else "reopen"].append(perf_counter_ns() - start)
        # A failed open invalidates the run.
        if not ok:
            raise RuntimeError("open failed")
        # Never strand the native lock or SQLite connection.
        try:
            yield run
        # Check delayed close failures before discarding the handle.
        finally:
            start = perf_counter_ns()
            closed = lib.rx_close(run)
            times["close"].append(perf_counter_ns() - start)
            # Do not silently drop delayed failures.
            if not closed:
                raise RuntimeError("close failed")
    # Release the parent even if opening the store failed.
    finally:
        os.close(parent)


def family_run(lib, native, directory, family, times):
    """Commit chronologically and fetch all versions in one deterministic shuffle."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        source, db = Path(tmp) / "input", Path(tmp) / "store"
        source.mkdir()
        db.mkdir()
        identity, records = prepare(directory, family, source)
        before = written()
        with opened(lib, native, True, db, identity, records, times) as run:
            # One transaction and exactly two immutable inserts per posterior.
            for keys, file, n, m, digest, _ in records:
                raw = file.read_bytes()
                # Catch damaged scratch inputs before starting a transaction.
                if sha256(raw).digest() != digest:
                    raise ValueError("scratch input mismatch")
                block, state = raw[:n], raw[n:]
                start = perf_counter_ns()
                ok = lib.rx_commit(run, keys, block, n, state, m)
                times["commit"].append(perf_counter_ns() - start)
                # No retries or omitted failures in the timing distribution.
                if not ok:
                    raise RuntimeError(f"{family}/{file.name}: commit failed")
        after = written()
        writes = None if before is None or after is None or after < before else after - before
        files = sum(p.stat().st_size for p in db.rglob("*") if p.is_file())
        random.Random(550).shuffle(records)
        with opened(lib, native, False, db, identity, records, times) as run:
            # Include both copies and read transaction completion in latency.
            for keys, file, n, m, digest, root in records:
                block = c.create_string_buffer(n)
                state = c.create_string_buffer(m)
                start = perf_counter_ns()
                ok = lib.rx_fetch(run, keys, block, n, state, m)
                times["fetch"].append(perf_counter_ns() - start)
                # Compare the signed wire and exact posterior outside timing.
                if not ok or sha256(block.raw + state.raw).digest() != digest:
                    raise ValueError(f"{family}/{file.name}: retained bytes mismatch")
                rows = {}
                # Recompute every commitment independently after the shuffled read.
                if restore(state.raw, rows, False) != root or tree(rows)[0] != root:
                    raise ValueError(f"{family}/{file.name}: root mismatch")
        return dict(targets=len(records), block_bytes=sum(r[2] for r in records),
                    state_bytes=sum(r[3] for r in records), file_bytes=files, writes=writes)


def run(directory, arm, level):
    """Collect one process-isolated store result across all eight families."""
    times = defaultdict(list)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = library(Path(tmp), level)
        families = {f: family_run(lib, arm == "native", directory, f, times) for f in sweep.FAMILIES}
    totals = {}
    # Leave unavailable write counters explicit.
    for field in next(iter(families.values())):
        values = [r[field] for r in families.values()]
        totals[field] = None if None in values else sum(values)
    timings = {k: dict(total=sum(v), count=len(v), **latency(v)) for k, v in times.items()}
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(arm=arm, level=level, platform=sys.platform, timings_ns=timings, totals=totals,
                peak_rss_bytes=rss if sys.platform == "darwin" else rss * 1024, families=families, failures=0)


# Spawn one process per arm and alternate which runs first on each repetition.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--arm", choices=("native", "sqlite"))
    parser.add_argument("--pairs", type=int, default=2)
    args = parser.parse_args()
    # Worker errors result in a nonzero exit, never an incomplete aggregate.
    if args.arm:
        print(json.dumps(run(args.directory, args.arm, "-O" + args.level), sort_keys=True), flush=True)
    # The paired driver runs sequentially on this host.
    else:
        # Alternation needs one pair in each ordering.
        if args.pairs < 2:
            parser.error("at least two pairs are needed to alternate order")
        # Use the same input directory and binaries across both arms.
        for pair in range(args.pairs):
            order = ("native", "sqlite") if pair % 2 == 0 else ("sqlite", "native")
            # A failed worker aborts the comparison.
            for arm in order:
                subprocess.run([sys.executable, "-B", __file__, args.directory, "--level",
                                args.level, "--arm", arm], check=True)
