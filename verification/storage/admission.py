#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Matched RXB1 import and shuffled snapshot replay for accepted signed blocks."""

import argparse
from collections import defaultdict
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
from time import perf_counter_ns, process_time_ns

from durable import Fact, Output, Span, replay
from matched import BUILD, PROFILE, latency, library, opened, restore, sweep, tree, verify, written
from payload import natural

FULL = sha256(struct.pack("<IIIQQQQI", 341, 600, 16, 235000000, 23500000000,
                          47000000, 16450000000, 19200)).digest()


class Capture:
    """Save only accepted STF outputs, then let the ordinary replay verify each step."""

    def __init__(self, engine, directory):
        """One isolated capture per family."""
        self.engine, self.directory = engine, directory
        self.records = []
        directory.mkdir()

    def __getattr__(self, name):
        """Delegate ordinary replay operations and fact checks."""
        return getattr(self.engine, name)

    def save(self, wire):
        """Frame the accepted map and all facts for identical worker inputs."""
        state = self.engine.state
        raw = self.engine.root + natural(len(state)) + b"".join(
            k + natural(len(v)) + v for k, v in state.items())
        parts = [wire, raw, self.engine.sealer, self.engine.accumulated, *self.engine.headers]
        data = b"".join(parts)
        (self.directory / str(len(self.records))).write_bytes(data)
        self.records.append((list(map(len, parts)), sha256(data).hexdigest()))

    def start(self, header, state):
        """Store the common anchor once even for sibling fixtures."""
        root = self.engine.start(header, state)
        # Repeated Full genesis resets the engine without inserting a duplicate.
        if not self.records:
            self.save(header)
        return root

    def step(self, wire, slot):
        """Rejected probes cannot reach the retained corpus."""
        result = self.engine.step(wire, slot)
        self.save(wire)
        return result


def prepare(out, vectors, level, full):
    """Run the real signed transition engine before measuring storage admission."""
    engine = replay.native(out, vectors, level, full=full)
    families = {}
    # Reuse the two Full schedules and fork geometry from durable.py.
    if full:
        import signed
        keys = signed.fixture(1023)["keys"]
        ed, _ = signed.ed25519(1023, b"")
        # Ticket and fallback states have distinct stores.
        for ticket in (False, True):
            family = "ticket" if ticket else "fallback"
            capture = Capture(engine, out / family)
            state, context, _ = signed.genesis(1023, ticket, keys, ed)
            # Build two competing branches from the same genesis.
            for first in (1, 2):
                capture.start(bytes(297), state)
                # Retain both versions at the common ending slot.
                for slot in (first, 3):
                    block = signed.block(engine.headers[0], engine.root, slot, context)
                    after, root = capture.step(block, slot)
                    # Verify every Full posterior before admitting it.
                    if root != signed.commitment(list(after.items())):
                        raise ValueError("Full commitment mismatch")
            families[family] = capture.records
    # Verify both manifests and all rejection cases for each Tiny family.
    else:
        # Authenticate and replay all eight pinned Tiny families.
        for family in sweep.FAMILIES:
            capture = Capture(engine, out / family)
            count = replay.family_steps(capture, vectors, family)
            # Preserve the anchor and exactly the accepted transitions.
            if len(capture.records) != count + 1:
                raise ValueError("unexpected accepted block count")
            families[family] = capture.records
    (out / "records.json").write_text(json.dumps(families))


def load(directory, index, record):
    """Verify every staged input before passing native pointers to it."""
    sizes, digest = record
    raw = (directory / str(index)).read_bytes()
    # Do not accept changes between alternating workers.
    if len(raw) != sum(sizes) or sha256(raw).hexdigest() != digest:
        raise ValueError("changed input")
    parts, at = [], 0
    # The first four fields precede the retained signed ancestry.
    for n in sizes:
        parts.append(raw[at:at+n])
        at += n
    return parts


def bridge(out, level, source=Path(__file__).with_suffix(".xlls")):
    """Extend the paired payload bridge with RXB1 import and snapshot calls."""
    lib = library(out, level, source)
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_admit.argtypes = [ptr, c.c_bool, ptr, ptr, size, ptr, ptr, ptr, size, ptr, size]
    lib.rx_snapshot.argtypes = lib.rx_admit.argtypes + [ptr, size, ptr]
    lib.rx_admit.restype = lib.rx_snapshot.restype = c.c_bool
    return lib


def transaction(lib, run, parts, full, read, cpu=None):
    """Time the real import or snapshot call with disjoint caller scratch."""
    wire, state, sealer, accumulated, *headers = parts
    rows = {}
    root = restore(state, rows, False)
    digest = blake2b(headers[0], digest_size=32).digest()
    fields = [wire, digest, root, sealer, accumulated]
    spans = (Span * len(fields))(*(Span(v, len(v)) for v in fields))
    count, depth = len(rows), len(headers)
    entries, order = (verify.Entry * count)(), (c.c_uint64 * count)()
    capacity = 160 + len(wire) + len(sealer) + len(accumulated) + len(state) + 9 * count
    raw = c.create_string_buffer(capacity)
    links = c.create_string_buffer(sum(len(h) + 96 for h in headers))
    values = (Output * count)() if read else verify.array(rows.items())
    args = (run, full, spans, values, count, entries, order, raw, len(raw), links, len(links))
    call = lib.rx_admit
    # Snapshots return borrowed views into the supplied storage.
    if read:
        ancestry, facts = (Fact * depth)(), (Fact * 3)()
        args += (ancestry, depth, facts)
        call = lib.rx_snapshot
    process = process_time_ns()
    start = perf_counter_ns()
    ok = call(*args)
    elapsed = perf_counter_ns() - start
    consumed = process_time_ns() - process
    # Fail before consuming any unchecked output lengths.
    if not ok:
        raise ValueError(f"{digest.hex()} {'snapshot' if read else 'admission'} failed")
    # Exclude host allocation and result checks from process CPU totals.
    if cpu is not None:
        cpu.append(consumed)
    # Compare each stored map, proof of ancestry, original wire and transition facts.
    if read:
        actual = {bytes(r.key): c.string_at(r.data, r.length) for r in values}
        chain = [c.string_at(h.data, h.length) for h in ancestry]
        recovered = [c.string_at(f.data, f.length) for f in facts]
        # Independently recompute the posterior outside the timed snapshot.
        if actual != rows or tree(actual)[0] != root or chain != headers or recovered != [wire, sealer, accumulated]:
            raise ValueError("wrong recovered map, ancestry or facts")
    return elapsed


def family_run(lib, native, full, directory, records, times, cpu):
    """Preserve exactly the same accepted versions in both stores."""
    header = load(directory, 0, records[0])[0]
    identity = os.urandom(32) + blake2b(header, digest_size=32).digest() + (FULL if full else PROFILE) + bytes(1)
    # Allow five operations per version and upper bounds for links, maps and framing.
    capacity = sum(sum(sizes) + 2 * sizes[0] + 4096 for sizes, _ in records)
    space = (5 * len(records), capacity)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        db = Path(tmp)
        before = written()
        with opened(lib, native, True, db, identity, records, times, space=space) as run:
            # Genesis is retained and charged separately from signed imports.
            for index, record in enumerate(records):
                parts = load(directory, index, record)
                phase = "admit" if index else "genesis"
                elapsed = transaction(lib, run, parts, full, False, cpu[phase])
                times[phase].append(elapsed)
        after = written()
        writes = None if before is None or after is None or after < before else after - before
        files = sum(p.stat().st_size for p in db.rglob("*") if p.is_file())
        order = list(range(len(records)))
        random.Random(550).shuffle(order)
        with opened(lib, native, False, db, identity, records, times, space=space) as run:
            # Reopen once and verify every retained version including genesis.
            for index in order:
                parts = load(directory, index, records[index])
                phase = "snapshot" if index else "genesis_snapshot"
                elapsed = transaction(lib, run, parts, full, True, cpu[phase])
                times[phase].append(elapsed)
    return dict(targets=len(records) - 1, file_bytes=files, writes=writes,
                block_bytes=sum(sizes[0] for sizes, _ in records[1:]))


def worker(directory, level, arm, full):
    """Run a single store in an isolated measurement process."""
    times = defaultdict(list)
    cpu = defaultdict(list)
    manifest = json.loads((directory / "records.json").read_text())
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level)
        families = {f: family_run(lib, arm == "native", full, directory / f, records, times, cpu)
                    for f, records in manifest.items()}
    totals = {}
    # Missing counters must stay unavailable rather than becoming zero.
    for field in next(iter(families.values())):
        values = [r[field] for r in families.values()]
        totals[field] = None if None in values else sum(values)
    timings = {k: dict(total=sum(v), count=len(v), **latency(v)) for k, v in times.items()}
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(arm=arm, level=level, full=full, platform=sys.platform, timings_ns=timings, totals=totals,
                process_cpu_ns={k: sum(v) for k, v in cpu.items()},
                peak_rss_bytes=rss if sys.platform == "darwin" else rss * 1024, families=families, failures=0)


# Keep the signed replay separate from each fresh storage worker.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--worker", choices=("native", "sqlite"))
    args = parser.parse_args()
    level = "-O" + args.level
    # A worker consumes the private captures prepared by the driver.
    if args.worker:
        print(json.dumps(worker(args.directory, level, args.worker, args.full), sort_keys=True), flush=True)
    # Authenticate and derive one common input for two alternating pairs.
    else:
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            prepare(Path(tmp), args.directory, level, args.full)
            # Never overlap timing processes.
            for arm in ("native", "sqlite", "sqlite", "native"):
                cmd = [sys.executable, "-B", __file__, tmp, "--level", args.level, "--worker", arm]
                subprocess.run(cmd + (["--full"] if args.full else []), check=True)
