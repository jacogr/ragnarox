#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline one-acknowledgment Tiny comparison. Default to correctness checks."""

import argparse
from collections import defaultdict
import ctypes as c
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import platform
import resource
import subprocess
import sys
import tempfile
from time import perf_counter_ns, process_time_ns

from checkpoint import written
from incremental import BUILD, PathBuffer, Version, bridge, digest, opened, require
from owner_tiny import MANIFEST, Tiny, bind, check_path, directory, manifest, provision_floor
from prefix import bind_prefix

ARMS = ("sqlite", "resident", "session")
PHASES = ("ingest", "ordinary", "full", "verify")


def native(lib):
    """Expose the no-create opener and native packet preflight."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.panel_damage.argtypes = [ptr, c.c_bool]
    lib.panel_damage.restype = None
    lib.panel_work.argtypes = [ptr, ptr]
    lib.panel_work.restype = None
    lib.panel_count.argtypes = [ptr, size]
    lib.panel_count.restype = c.c_bool
    lib.panel_open.argtypes = [ptr, c.c_bool, c.c_int, ptr, size, ptr, ptr, ptr, size, ptr, size, ptr, size]
    lib.panel_head.argtypes = [ptr, ptr, size]
    lib.panel_check.argtypes = [ptr, ptr, size, ptr, ptr, ptr]
    lib.panel_open.restype = lib.panel_head.restype = lib.panel_check.restype = c.c_bool
    return bind(lib)


def stage(case, folder):
    """Prepare immutable common input once, outside every measured worker."""
    folder.mkdir()
    require(case.parents[1:] == list(range(case.n-1)), "nonlinear family")
    hashes = []
    # Every timed dispatch uses these exact prevalidated bytes.
    for i in range(1, case.n):
        packet = case.packet(i)
        (folder / str(i)).write_bytes(packet)
        hashes.append(sha256(packet).hexdigest())
    meta = dict(versions=[[v.target.hex(), v.path, v.size, v.count, v.edits] for v in case.h.versions],
                digests=[digest(r).hex() for r in case.records], packets=hashes,
                floors=[r.hex() for r in case.floors], identity=case.h.identity.hex())
    raw = json.dumps(meta, sort_keys=True).encode()
    (folder / "meta").write_bytes(raw)
    return sha256(raw).hexdigest()


def seed(lib, case, arm):
    """Create and close one anchor with its durable initial floor."""
    # The session requires its own independent catalog and owner.
    if arm == "session":
        case.seed(lib)
        return
    case.store.mkdir()
    case.witness.mkdir()
    anchor = case.anchor
    with opened(lib, arm == "resident", True, case.store, anchor.identity, anchor.versions,
                defaultdict(list), space=(1, len(anchor.log))) as run:
        PathBuffer(lib, anchor.versions).publish(run, 0, case.records[0])
    children = (case.store / "db",) if arm == "resident" else ()
    provision_floor(lib, case, children)


class Adapter:
    """One fresh worker with disjoint immutable packets, replay and retained path."""

    def __init__(self, lib, folder, root, arm, phase, expected):
        """Allocate worker-owned buffers before opening the store."""
        self.lib, self.arm, self.phase = lib, arm, phase
        self.store, self.witness = root / "store", root / "witness"
        raw = (folder / "meta").read_bytes()
        require(sha256(raw).hexdigest() == expected, "changed workload")
        meta = json.loads(raw)
        self.identity = bytes.fromhex(meta["identity"])
        self.versions = [Version(bytes.fromhex(t), tuple(p), n, k, e) for t, p, n, k, e in meta["versions"]]
        self.floors = list(map(bytes.fromhex, meta["floors"]))
        self.digests = list(map(bytes.fromhex, meta["digests"]))
        self.n = len(self.versions)
        self.target = max(i for i, v in enumerate(self.versions) if len(v.path) == 8)
        self.packets = []
        self.writer = phase == "ingest"
        self.resident = arm == "resident"
        self.session = arm == "session"
        self.live = False
        self.run = None
        self.memory = {}
        # Exclude fixture file reads and hashing from commit measurements.
        if self.writer:
            # Bind every input to its exact adjacent floors.
            for i, checksum in enumerate(meta["packets"], 1):
                packet = (folder / str(i)).read_bytes()
                require(sha256(packet).hexdigest() == checksum and packet[4:640] == self.floors[i-1]
                        and packet[640:1276] == self.floors[i], "packet substitution")
                self.packets.append(packet)
        self.memory["packet_bytes"] = sum(map(len, self.packets))
        # The incremental writer owns its full path and gate internally.
        if self.session and self.writer:
            self.handle = c.create_string_buffer(lib.rx_session_size())
            self.memory["session"] = len(self.handle)
            return
        self.path = PathBuffer(lib, self.versions)
        self.memory["path"] = sum(c.sizeof(x) for x in (self.path.path, self.path.cells, self.path.edits,
                                                        self.path.rows, self.path.storage))
        # Cold session admission retains a pinned bounded reader.
        if self.session:
            self.handle = c.create_string_buffer(lib.rx_suffix_size())
            self.memory["suffix"] = len(self.handle)
            return
        self.run = c.create_string_buffer(lib.rx_run_size())
        self.db = bytes(self.store / "rx.db") + bytes(1)
        self.memory["run"] = len(self.run)
        # Ordinary writers use the same packet parser and logical receipt derivation.
        if self.writer:
            self.scratch = c.create_string_buffer(lib.rx_batch_size())
            self.memory["batch"] = len(self.scratch)
        count = self.n if self.resident else 0
        prior = 1 if self.writer else self.n
        self.rows = c.create_string_buffer(count * lib.rx_row_size())
        self.log = c.create_string_buffer(sum(v.size+262 for v in self.versions[:prior]) if self.resident else 0)
        self.stage = c.create_string_buffer(sum(v.size+49 for v in self.versions[prior:]) if self.resident else 0)
        self.memory.update(index=len(self.rows), log=len(self.log), staging=len(self.stage))

    def open(self, parent):
        """Use the exact preseeded or final tip without creating missing files."""
        floor = self.floors[0 if self.writer else -1]
        # Successful admission retains its gate through all reads.
        if self.session:
            with directory(self.store / "owner") as owner:
                self.run = self.lib.tiny_reader(self.handle, parent, owner, floor)
                self.live = bool(self.run)
        # SQLite and resident open with their ordinary recovery rules.
        else:
            self.live = self.lib.panel_open(self.run, self.resident, parent, self.db, len(self.db), self.identity,
                                            floor[383:596], self.rows, self.n, self.log, len(self.log),
                                            self.stage, len(self.stage))
        require(self.live, "open")
        # Reject a different resident head even if replay accepted the expected prefix.
        if self.resident:
            require(self.lib.panel_head(self.run, floor[383:596], 1 if self.writer else self.n), "wrong head")

    def close(self):
        """A consumed handle is never closed a second time."""
        # Failed session dispatch already closed its own gate.
        if not self.live:
            return
        self.live = False
        # The suffix pin and writer have distinct cleanup functions.
        if self.session:
            finish = self.lib.rx_session_finish if self.writer else self.lib.tiny_close
            require(finish(self.handle), "session finish")
        # Both ordinary adapters release their original handles.
        else:
            require(self.lib.rx_close(self.run), "close")

    def read(self, index):
        """Check exact record identity in addition to the native wire and GP checks."""
        v = self.versions[index]
        # Start from an empty arena at every self-contained checkpoint.
        if not v.target[-1]:
            self.path.reset()
        offset = self.path.offset
        self.path.step(self.run, index)
        require(digest(memoryview(self.path.storage)[offset:offset+v.size]) == self.digests[index],
                "record mismatch")

    def dispatch(self, parent, i, packet, output):
        """Return restores and physical inserts only after a checked commit."""
        lib = self.lib
        # The real session validates the packet and derives its engine response.
        if self.session:
            counters = (c.c_uint64 * 10)()
            args = packet, len(packet), output, counters
            # Cold admission belongs to the first update.
            self.live = lib.rx_session_open(self.handle, parent, *args) if i == 1 else lib.rx_session_submit(
                self.handle, *args)
            require(self.live, "session dispatch")
            return counters[7], counters[8], counters[0]
        # Ordinary adapters retain their path across direct successors.
        if i == 1:
            self.open(parent)
            self.read(0)
        v = self.versions[i]
        require(self.path.current == i-1 and lib.panel_check(self.scratch, packet, len(packet),
                                                             self.path.path, v.target, output), "preflight")
        # Reset only after confirming the checkpoint's actual parent.
        if not v.target[-1]:
            self.path.reset()
        offset = self.path.offset
        require(len(packet) == 1698+v.size and offset+v.size <= len(self.path.storage), "write span")
        # Retain exactly one owned copy until the next reset.
        c.memmove(c.byref(self.path.storage, offset), c.cast(packet, c.c_void_p).value+1698, v.size)
        self.path.step(self.run, i, True)
        # SQLite's immutable write already checked sqlite3_changes before COMMIT.
        if self.resident:
            require(lib.panel_head(self.run, self.floors[i][383:596], i+1), "journal insert")
        return 0, 1, int(i == 1)


def stamp():
    """Capture raw wall and process CPU nanoseconds together."""
    return perf_counter_ns(), process_time_ns()


def ingest(a, now):
    """Measure from pre-dispatch through checked close, including all gaps."""
    samples = []
    output = c.create_string_buffer(636)
    with directory(a.store) as parent, directory(a.witness) as witness:
        start = now()
        # Even a failed external barrier can leave the engine open.
        try:
            # One outstanding intent and one external acknowledgment per block.
            for i, packet in enumerate(a.packets, 1):
                begin = now()
                require(a.lib.tiny_intent(witness, packet, len(packet)), "intent")
                installed = now()
                restores, writes, initial = a.dispatch(parent, i, packet, output)
                require(initial == int(i == 1) and restores == (a.versions[i].target[-1] if a.session else 0),
                        "unexpected path work")
                require(writes == 1 and bytes(output) == a.floors[i], "engine outcome")
                committed = now()
                require(a.lib.tiny_advance(witness, a.floors[i], output), "acknowledgment")
                acknowledged = now()
                samples.append((begin, installed, committed, acknowledged, restores, writes, len(packet), initial))
        # Retain the checked finish in the enclosing wall and CPU totals.
        finally:
            closing = now()
            a.close()
        end = now()
    require(len(samples) == a.n-1, "incomplete ingestion")
    return dict(start=start, samples=samples, closing=closing, end=end)


def recover(a, now, oracle=None):
    """Measure ordinary and complete admission in separate fresh processes."""
    with directory(a.store) as parent, directory(a.witness) as witness:
        start = now()
        # Hold the same gate through the first usable ordered view.
        try:
            require(a.lib.tiny_floor(witness, a.floors[-1]), "external floor")
            a.open(parent)
            replay = (c.c_uint64 * 7)()
            # Preserve mandatory session replay and separate suffix derivation.
            if a.session:
                a.lib.panel_work(a.handle, replay)
                require(replay[0] == a.n and replay[5] == a.n-1, "cold work")
            # Full signed history and independent verification also exclude surplus keys.
            if a.arm == "sqlite" and a.phase != "ordinary":
                require(a.lib.panel_count(a.run, a.n), "SQLite key population")
            # Session admission already replayed the authenticated suffix.
            if a.phase == "full" and not a.session:
                # The signed family is a single chain with checkpoint resets.
                for i in range(a.n):
                    a.read(i)
            ready = now()
            # Reconstruct the same final depth-seven target on every adapter.
            for i in a.versions[a.target].path:
                a.read(i)
            a.path.materialize()
            usable = now()
            # The independent oracle runs in its own untimed worker.
            if oracle is not None:
                # Include the anchor and every stride boundary.
                for i in reversed(range(a.n)):
                    a.path.recover(a.run, i)
                    a.path.materialize()
                    check_path(a.lib, oracle, a.path, i)
        # Any close failure invalidates the run.
        finally:
            a.close()
        end = now()
    return dict(start=start, ready=ready, usable=usable, end=end, target=a.target, replay=list(replay),
                journal_rows=a.n if a.resident or a.session else 0,
                verified_rows=a.n if a.session or a.phase == "full" else 0, target_reads=8)


def worker(args):
    """Run exactly one family phase. Preserve unsupported process counters as null."""
    library, folder, root, name, arm, phase, expected = args.worker
    lib = native(c.CDLL(library))
    a = Adapter(lib, Path(folder), Path(root), arm, phase, expected)
    timed = args.measure and phase != "verify"
    now = stamp if timed else lambda: None
    before = written() if timed else None
    # The writer may never depend on the independent oracle.
    if phase == "ingest":
        result = ingest(a, now)
    # Verify all accepted versions outside the measured processes.
    elif phase == "verify":
        oracle = Tiny(args.source, Path(root), name)
        require(oracle.floors == a.floors and oracle.h.versions == a.versions, "changed oracle")
        require({p.name for p in a.witness.iterdir()} == {"floor"}, "pending witness")
        # Inspect actual on-disk framing independently of successful reads.
        if a.session:
            oracle.check_disk()
        # The resident journal must match exactly, with no trailing bytes.
        elif a.resident:
            db = a.store / "db"
            require((db / "log").read_bytes() == oracle.h.log and
                    (db / "tip").read_bytes() == oracle.h.tips[-1], "resident bytes")
        recover(a, now, oracle)
        return
    # Neither recovery worker inherits an admitted reader or writer.
    else:
        result = recover(a, now)
    after = written() if timed else None
    # Only the explicitly requested comparison records performance counters.
    if timed:
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        result.update(rss=rss * (1 if sys.platform == "darwin" else 1024),
                      written=None if before is None or after is None else after-before)
    print(json.dumps(dict(result, buffers=a.memory)))


def logical(path):
    """Count final file lengths separately from process-attributed writes."""
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def trial(args, lib, folder, root, name, arm, expected):
    """Start from an independently checked anchor and retain all phase outcomes."""
    case = Tiny(args.source, root, name)
    seed(lib, case, arm)
    base = case.base_files() if arm == "session" else None
    result = dict(anchor=logical(case.store), checkpoints=sum(v.target[-1] == 0 for v in case.h.versions[1:]))
    del case
    # A worker has no predecessor's Python allocations, native state or open descriptors.
    for phase in PHASES:
        command = [sys.executable, "-B", __file__, args.source, "--worker", lib._name, folder, root,
                   name, arm, phase, expected]
        # Correctness-only invocations never opt in to sampling.
        if args.measure:
            command.append("--measure")
        raw = subprocess.check_output(command, close_fds=True)
        # Verification is a pass/fail condition, never a latency sample.
        if phase != "verify":
            result[phase] = json.loads(raw)
    result.update(store=logical(root / "store"), witness=logical(root / "witness"))
    # Check that successful writes did not replace either immutable base file.
    if base is not None:
        require(Tiny(args.source, root, name).base_files() == base, "base changed")
    return result


def controls(lib, folder, expected, source, root):
    """Challenge checkpoint edges, malformed payloads and physical key coverage."""
    # Use disposable copies, outside all reported workers.
    for arm in ARMS:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            case = Tiny(source, Path(tmp), folder.name)
            seed(lib, case, arm)
            a = Adapter(lib, folder, Path(tmp), arm, "ingest", expected)
            output = c.create_string_buffer(636)
            with directory(a.store) as parent, directory(a.witness) as witness:
                # Any refusal invalidates the run and its volatile handles.
                try:
                    # Reach the parent of the first checkpoint via ordinary commits.
                    for i in range(1, 8):
                        packet = a.packets[i-1]
                        require(lib.tiny_intent(witness, packet, len(packet)), "control intent")
                        require(a.dispatch(parent, i, packet, output)[1] == 1, "control insert")
                        require(lib.tiny_advance(witness, a.floors[i], output), "control advance")
                    packet = a.packets[7]
                    # The valid checkpoint names a different parent from this older path.
                    if not a.session:
                        wrong = PathBuffer(lib, a.versions)
                        wrong.recover(a.run, 7)
                        require(lib.panel_check(a.scratch, packet, len(packet), wrong.path,
                                                a.versions[8].target, output), "valid checkpoint")
                        # Hold depth constant and isolate each parent comparison.
                        for root_field in (False, True):
                            lib.panel_damage(wrong.path, root_field)
                            require(not lib.panel_check(a.scratch, packet, len(packet), wrong.path,
                                                        a.versions[8].target, output), "wrong parent field")
                            lib.panel_damage(wrong.path, root_field)
                        later = a.packets[15]
                        require(not lib.panel_check(a.scratch, later, len(later), wrong.path,
                                                    a.versions[16].target, output), "wrong checkpoint parent")
                    damaged = packet[:-1] + bytes([packet[-1] ^ 1])
                    require(lib.tiny_intent(witness, damaged, len(damaged)), "damaged intent")
                    # Refusal must precede any physical insertion.
                    try:
                        a.dispatch(parent, 8, damaged, output)
                    # Only the intended native rejection satisfies this control.
                    except ValueError as exc:
                        require(str(exc) == ("session dispatch" if a.session else "preflight"), "wrong refusal")
                    # A returned result would authorize the damaged packet.
                    else:
                        raise ValueError("malformed commit")
                    require((a.witness / "floor").read_bytes() == damaged, "lost intent")
                    # Deliberately insert an extra valid but unauthorized SQLite key.
                    if arm == "sqlite":
                        require(lib.panel_count(a.run, 8), "changed population")
                        a.path.publish(a.run, 8, case.records[8])
                        require(not lib.panel_count(a.run, 8) and lib.panel_count(a.run, 9), "surplus row")
                    # Both journals must end at the last accepted tip.
                    else:
                        tip = case.h.tips[8]
                        end = int.from_bytes(tip[109:117], "little")
                        require((a.store / "db/log").read_bytes() == case.h.log[:end] and
                                (a.store / "db/tip").read_bytes() == tip, "changed journal")
                # A failed session call has already released its own gate.
                finally:
                    a.close()


def bind_file(chain, name, data):
    """Frame each exact filename and payload to exclude reordered or duplicated samples."""
    chain.update(name.encode()+bytes(1)+len(data).to_bytes(8, "little")+data)


def run(args):
    """Stop at the first discrepancy and never replace an interrupted sample."""
    args.output.mkdir()
    families = sorted(manifest(args.source))
    orders = list(permutations(ARMS)) if args.measure else [ARMS]
    source = Path(__file__).with_suffix(".xlls")
    # The comparison still needs both transactional adapters in one image.
    lib = native(bind_prefix(bridge(args.output, "-O"+args.level, source)))
    binary = Path(lib._name)
    plan = dict(platform=platform.platform(), python=sys.version, level=args.level, measure=args.measure,
                binary=sha256(binary.read_bytes()).hexdigest(), manifest=MANIFEST, families=families,
                sqlite=sha256((BUILD / "storage/sqlite3.o").read_bytes()).hexdigest(),
                revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                orders=orders, inputs={}, drivers={p.name: sha256(p.read_bytes()).hexdigest() for p in
                    (Path(__file__), source, source.with_name("comparison_report.py"), source.with_name("owner_tiny.py"))})
    # Retain exact workload identifiers for every repeated arm.
    for name in families:
        case = Tiny(args.source, args.output, name)
        plan["inputs"][name] = stage(case, args.output / name)
        del case
    chain = sha256()
    plan_bytes = json.dumps(plan, indent=2).encode()
    bind_file(chain, "plan.json", plan_bytes)
    (args.output / "plan.json").write_bytes(plan_bytes)
    # Run destructive negative controls only in the untimed correctness panel.
    if not args.measure:
        controls(lib, args.output / families[0], plan["inputs"][families[0]], args.source, args.output)
    # One full six-order balanced cycle, or a single untimed check.
    for index, order in enumerate(orders):
        # Keep the fixed family order identical between adapters.
        for arm in order:
            count = 0
            # Every fresh store gets an anchor outside the ingestion boundary.
            for name in families:
                with tempfile.TemporaryDirectory(dir=args.output) as tmp:
                    raw = trial(args, lib, args.output / name, Path(tmp), name, arm, plan["inputs"][name])
                count += len(raw["ingest"]["samples"])
                filename = f"{index}-{arm}-{name}.json"
                payload = json.dumps(raw, sort_keys=True).encode()
                bind_file(chain, filename, payload)
                (args.output / filename).write_bytes(payload)
            require(count == 1000, "transition count")
            print(index, arm, count, flush=True)
    (args.output / "complete").write_text(chain.hexdigest())


def main():
    """Require an explicit optimized comparison request for any timing samples."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--worker", nargs=7)
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    require(not args.measure or args.level == "3", "timing requires optimized build")
    # Workers consume only an explicitly prepared, private workload.
    if args.worker:
        worker(args)
        return
    require(args.output and args.output.resolve().is_relative_to(BUILD.resolve()), "use a fresh build directory")
    args.output = args.output.resolve()
    run(args)


# Importing the module must never launch a panel.
if __name__ == "__main__":
    main()
