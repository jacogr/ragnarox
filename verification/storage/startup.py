#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare verified startup routes on the same stopped RXD1 log and accepted forks."""

import argparse
from contextlib import contextmanager
import ctypes as c
from hashlib import blake2b
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
from time import perf_counter_ns, process_time_ns

from growth import FRAMING, HEADER, capture, combine, manifest_versions, read_pass, receipt
from incremental import BUILD, FULL, PROFILE, PathBuffer, bind_path, bridge, digest, plan, require, sweep
from prefix import History
from prefix_pair import bind, directory, expected, prepare
from reopen import bind_reader, pinned

ROUTES = ("bounded", "missing", "middle", "tip", "lost")
SOURCE = Path(__file__).with_name("prefix_pair.xlls")


@contextmanager
def admitted(lib, root, inputs, ack, publish=False):
    """Time the lock and native admission separately from setup and selected reads."""
    identity, tip, history, capacity = inputs
    require(len(identity) == 97 and len(tip) == 213 and len(ack) == 282, "owner ABI")
    require(len(history) % 169 == 0, "manifest stride")
    size = 217 + 177 * (len(history) // 169)
    pin = c.create_string_buffer(lib.rx_prefix_size())
    run = c.create_string_buffer(lib.rx_run_size())
    reader = c.create_string_buffer(lib.rx_run_size())
    scratch = c.create_string_buffer(capacity)
    cache, out = c.create_string_buffer(size), c.create_string_buffer(size)
    result = c.create_string_buffer(282)
    with directory(root) as parent, directory(root / "owner") as owner:
        start, tick = perf_counter_ns(), process_time_ns()
        require(lib.rx_pair_lock(run, parent), "journal lock")
        # A failed admission or close invalidates the entire worker.
        try:
            locked = perf_counter_ns()
            ok = lib.rx_pair(run, reader, pin, owner, identity, tip, ack, False, publish, 0,
                             history, len(history), cache, scratch, capacity, out, size, result)
            cpu = process_time_ns() - tick
            end = perf_counter_ns()
            require(ok, "catalog admission")
            stats = dict(lock_ns=locked - start, admission_ns=end - locked, open_ns=end - start,
                         open_cpu_ns=cpu, cache_input=len(cache), scratch=capacity,
                         retained=len(run) + len(reader) + len(pin) + size, output=size,
                         receipt_output=len(result), operations=len(history) // 169)
            c.memset(cache, 0x55, size)
            c.memset(scratch, 0x55, capacity)
            del cache, scratch
            yield reader, digest(out), bytes(result), stats
        # The catalog reader borrows its locked descriptor through the last path.
        finally:
            require(lib.rx_pair_release(run), "journal release")


def worker(source, lib, root, route, observer=None):
    """Measure one route per process, including identical post-read oracle checks."""
    raw, selected, refs, targets, entries, previous, current = json.load(sys.stdin)
    identity, tip, history, old, new = map(bytes.fromhex, (raw, selected, entries, previous, current))
    versions = manifest_versions(refs, targets)
    count = len(versions)
    require(len(history) == 169 * count and len(new) == len(old) == 282, "incomplete history")
    require(new[5:218] == tip and len(tip) == HEADER, "wrong final receipt")
    cut = count // 2
    require(int.from_bytes(old[106:114], "little") == cut, "wrong prefix")
    log = sum(v.size + HEADER + FRAMING for v in versions)
    require((root / "db/log").stat().st_size == log, "different log length")
    capacity = max(v.size for v in versions) + FRAMING
    # Isolate one-time path allocation from recovery and every lookup.
    if observer is not None:
        started = perf_counter_ns()
    path = PathBuffer(lib, versions)
    # The observer also records each buffer capacity before use.
    if observer is not None:
        observer.allocated(path, perf_counter_ns() - started)
    prefix = 0
    # The bounded adapter includes its lock, replay, barriers and lock release in open.
    if route == "bounded":
        with pinned(lib, root, identity, log, count, 32, capacity, True) as opened:
            run, pin, elapsed, cpu, stats = opened
            require(stats["operations"] == count and receipt(lib, run, pin, True) == tip, "bounded receipt")
            stats.update(open_ns=elapsed, open_cpu_ns=cpu, cache_input=0, output=0, receipt_output=0)
            reads = read_pass(source, refs, path, run, observer)
    # Catalog recovery uses a named owner and only the explicitly acknowledged floor.
    else:
        ack = new if route == "tip" else old
        # A verified prefix needs scratch only for the largest remaining mutation.
        if route in ("middle", "tip"):
            prefix = count if route == "tip" else cut
            capacity = max((v.size + FRAMING for v in versions[prefix:]), default=0)
        inputs = identity, tip, history, capacity
        with admitted(lib, root, inputs, ack) as (run, commitment, result, stats):
            require(commitment == new[218:250], "wrong selected catalog")
            require(result == (new if route in ("tip", "lost") else old), "wrong owner")
            reads = read_pass(source, refs, path, run, observer)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    stats.update(reads, route=route, log=log, prefix=prefix, replayed=count - prefix,
                 first_ns=stats["open_ns"] + reads["lookup_ns"], remaining_ns=reads["read_ns"] - reads["lookup_ns"],
                 rss=rss if sys.platform == "darwin" else rss * 1024, history_bytes=len(history))
    return stats


def snapshot(base, root, catalog, owner=True):
    """Share the exact stopped journal inode and isolate replaceable owner namespaces."""
    root.mkdir()
    # Hard links pin identical bytes while each case gets its own directory barriers.
    for name in ("db", "owner"):
        (root / name).mkdir(mode=0o700)
    # Neither the stopped writer nor any reader mutates these three files.
    for name in ("db/log", "db/tip", "db/lock"):
        os.link(base / name, root / name)
    # The bounded control has neither a catalog nor an external receipt file.
    if owner:
        os.link(base / "owner/receipt", root / "owner/receipt")
    # Only verified-prefix cases have a selected catalog available.
    if catalog:
        os.link(base / "db/rxv.a", root / "db/rxv.a")


def fixtures(lib, source, root, refs, full):
    """Commit one log and prepare midpoint, absent and advanced owner states."""
    middle, missing, tip = (root / name for name in ("middle", "missing", "tip"))
    middle.mkdir()
    versions = plan(source, refs, 8, middle, capture)
    records = [(middle / str(i)).read_bytes() for i in range(len(refs))]
    parents = [capture(source, i, ref)[0][:32] for i, ref in enumerate(refs)]
    h = History(middle, versions, records, parents, FULL if full else PROFILE)
    cut = len(refs) // 2
    inputs = prepare(lib, h, records, cut)
    old = expected(h, cut, 0)[1]
    catalog, new = expected(h, len(refs), 1)
    snapshot(middle, root / "bounded", False, owner=False)
    snapshot(middle, missing, False)
    snapshot(middle, tip, True)
    # Record the full verified advance separately. Its duration includes both publications.
    with admitted(lib, tip, inputs, old, publish=True) as (_, commitment, result, stats):
        require((commitment, result) == (digest(catalog), new), "wrong publication")
        advance = stats["open_ns"]
    require((middle / "owner/receipt").read_bytes() == old == (missing / "owner/receipt").read_bytes(),
            "old owner changed")
    require((tip / "owner/receipt").read_bytes() == new and (tip / "db/rxv.b").read_bytes() == catalog,
            "new owner missing")
    targets = [(v.target.hex(), v.path, v.size, v.count, v.edits) for v in versions]
    manifest = [h.identity.hex(), h.tips[-1].hex(), refs, targets, inputs[2].hex(), old.hex(), new.hex()]
    return json.dumps(manifest), advance, digest(h.log).hex(), h.tips[-1]


def verify_journal(case, original, oracle, tip):
    """Check the pinned inode, full journal and tip outside the worker measurement."""
    checksum = blake2b(digest_size=32)
    with (case / "db/log").open("rb") as stream:
        require(os.path.samestat(original, os.fstat(stream.fileno())), "journal inode changed")
        # Streaming the entire file can warm the shared OS page cache.
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    actual = checksum.hexdigest()
    require(actual == oracle and (case / "db/tip").read_bytes() == tip, "journal or tip changed")
    return actual


def panel(lib, source, root, refs, full):
    """Run forward and reverse orders with a fixed target and one verified publication."""
    manifest, advance, oracle, tip = fixtures(lib, source, root, refs, full)
    original = (root / "middle/db/log").stat()
    cases = dict(bounded="bounded", missing="missing", middle="middle", tip="tip", lost="tip")
    results = []
    # Reconciliation sees the new owner with the previous external acknowledgment.
    for sequence, route in enumerate((*ROUTES, *reversed(ROUTES)), 1):
        case = root / cases[route]
        before = verify_journal(case, original, oracle, tip)
        cmd = [sys.executable, "-B", __file__, source, "--worker", lib._name, case, route]
        response = subprocess.run(cmd, input=manifest, stdout=subprocess.PIPE,
                                  check=True, text=True)
        after = verify_journal(case, original, oracle, tip)
        row = json.loads(response.stdout)
        row.update(log_before=before, log_after=after)
        # Disk figures are logical per-case bytes and exclude the shared log.
        row.update(sequence=sequence, catalog_disk=sum(p.stat().st_size for p in (case / "db").glob("rxv.*")),
                   owner_disk=0 if route == "bounded" else (case / "owner/receipt").stat().st_size)
        results.append(row)
    # Refuse the whole panel on any disagreement about the workload.
    for field in ("log", "operations", "first_hash", "row_reads", "path_buffers", "peak_cells"):
        require(len({row[field] for row in results}) == 1, ("unmatched reader", field))
    return dict(advance_ns=advance, readers=results, log_blake2b256=oracle,
                fresh_process=True, page_cache="shared, full journal read before each worker")


def study(lib, source, full, limits, experiment=panel):
    """Use the accepted growth families, without dropping anchors or siblings."""
    families = json.loads((source / "records.json").read_text())
    expected_sizes = {"fallback": 5, "ticket": 5} if full else {
        name: steps + 1 for name, (steps, _) in sweep.FAMILIES.items()
    }
    require({k: len(v) for k, v in families.items()} == expected_sizes, "wrong capture")
    groups = [(k, {k: v}, 4) for k, v in families.items()] if full else [
        ("tiny", families, n) for n in limits
    ]
    # Each scale gets an independent namespace for the chosen reader comparison.
    for name, group, limit in groups:
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            refs = combine(source, group, limit)
            transitions = sum(min(len(rows) - 1, limit) for rows in group.values())
            require(len(refs) == 1 + transitions - (0 if full else 2), "unexpected fork geometry")
            result = experiment(lib, source, Path(tmp), refs, full)
            result.update(family=name, limit=limit, transitions=transitions)
            print(json.dumps(result, sort_keys=True), flush=True)


def main():
    """Build once and load the same native image in every fresh worker."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--limits", type=int, nargs="+", choices=(10, 32, 100, 200), default=[10, 32, 100, 200])
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    # The child receives only the approved fixture manifest over stdin.
    if args.worker:
        library, root, route = args.worker
        require(route in ROUTES, "unknown route")
        lib = bind_reader(bind_path(bind(c.CDLL(library))))
        print(json.dumps(worker(args.source, lib, Path(root), route)))
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bind(bridge(Path(tmp), "-O3", SOURCE))
        # Keep Full controls separate because they have distinct genesis states.
        if args.full:
            study(lib, args.full, True, ())
        study(lib, args.source, False, args.limits)


# Never start a measurement implicitly.
if __name__ == "__main__":
    main()
