#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify every signed Tiny transition with one durable session acknowledgment."""

import argparse
from bisect import bisect_left
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from growth import capture, combine
from incremental import BUILD, PROFILE, PathBuffer, digest, plan, require, restore, sweep
from owner_session import call, expired, native
from owner_suffix import receipt
from prefix import History, flip, le
from prefix_pair import directory, expected, prepare
from resume import build

MANIFEST = "d00937be32ba0a34d9085960d6abfea993c33efb11138656609d3bccc3108645"


def bind(lib):
    """Use one verification image for the witness, session and cold reader."""
    ptr, fd, size = c.c_void_p, c.c_int, c.c_uint64
    lib.tiny_sync.argtypes = [fd]
    lib.tiny_sync.restype = c.c_bool
    lib.tiny_seed.argtypes = lib.tiny_floor.argtypes = [fd, ptr]
    lib.tiny_intent.argtypes = [fd, ptr, size]
    lib.tiny_advance.argtypes = [fd, ptr, ptr]
    lib.tiny_seed.restype = lib.tiny_floor.restype = c.c_bool
    lib.tiny_intent.restype = lib.tiny_advance.restype = c.c_bool
    lib.tiny_reader.argtypes = [ptr, fd, fd, ptr]
    lib.tiny_reader.restype = ptr
    lib.tiny_close.argtypes = [ptr]
    lib.tiny_close.restype = c.c_bool
    lib.tiny_range.argtypes = [ptr, ptr, size, ptr, ptr, ptr]
    lib.tiny_range.restype = c.c_bool
    return native(lib)


def manifest(source):
    """Pin the exact STF capture manifest before trusting any per-file hash."""
    raw = (source / "records.json").read_bytes()
    require(sha256(raw).hexdigest() == MANIFEST, "wrong signed capture manifest")
    families = json.loads(raw)
    expected_counts = {k: steps + 1 for k, (steps, _) in sweep.FAMILIES.items()}
    require({k: len(v) for k, v in families.items()} == expected_counts, "capture counts")
    return families


class Tiny:
    """Independent byte oracle in publication order, with one rolling commitment."""

    def __init__(self, source, root, name):
        self.source, self.name = source, name
        self.store, self.witness = root / "store", root / "witness"
        families = manifest(source)
        # Compare every original field before collapsing shared versions.
        if name == "combined":
            self.refs = combine(source, families, 200)
            require(len(self.refs) == 999, "combined history")
        # Never deduplicate a family's transitions against another store.
        else:
            self.refs = [(name, i, row) for i, row in enumerate(families[name])]
        self.n = len(self.refs)
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            versions = plan(source, self.refs, 8, Path(tmp), capture)
            self.records = [(Path(tmp) / str(i)).read_bytes() for i in range(self.n)]
        self.parents = [0]
        positions = {versions[0].target[:32]: 0}
        # Even a checkpoint must name its actual earlier parent and prior root.
        for i in range(1, self.n):
            wire = capture(source, i, self.refs[i])[0]
            parent = positions[wire[:32]]
            target = versions[i].target
            require(wire[32:64] == versions[parent].target[32:64] and
                    target[-1] == (versions[parent].target[-1] + 1) % 8, "wrong parent")
            require(target[:32] not in positions, "repeated immutable key")
            self.parents.append(parent)
            positions[target[:32]] = i
        parents = [bytes(32)] + [versions[j].target[:32] for j in self.parents[1:]]
        instance = digest(b"tiny/639/" + name.encode())
        self.h = History(self.store, versions, self.records, parents, PROFILE, instance=instance)
        self.anchor = History(self.store, versions[:1], self.records[:1], parents[:1], PROFILE, instance=instance)
        self.floors = [receipt(self.anchor, 1, 0)]
        base = self.floors[0][:383]
        # Extend exactly once per version instead of regenerating a growing prefix.
        for i in range(1, self.n):
            chain = digest(b"RXU1/row" + self.floors[-1][-32:] + le(i) + self.h.rows[i])
            self.floors.append(base + self.h.tips[i + 1] + le(i) + chain)
        require(self.floors[-1] == receipt(self.h, 1, 0), "independent commitment")

    def packet(self, i):
        """One immutable insert, including a signed checkpoint's real prior root."""
        require(0 < i < self.n, "packet ordinal")
        root = self.h.versions[self.parents[i]].target[32:64]
        return (b"RXQ1" + self.floors[i-1] + self.floors[i] + le(1) + self.h.entries[i] +
                root + self.h.tips[i+1] + self.records[i])

    def base_files(self):
        """Detect replacement even if the original catalog bytes reappear."""
        paths = (self.store / "db/rxv.a", self.store / "owner/receipt")
        return [(p.stat().st_dev, p.stat().st_ino, p.read_bytes()) for p in paths]

    def seed(self, lib):
        """Provision the anchor and independent initial floor outside ingestion."""
        self.store.mkdir()
        self.witness.mkdir()
        prepare(lib, self.anchor, self.records[:1], 1)
        provision_floor(lib, self, (self.store / "db", self.store / "owner"))

    def check_disk(self):
        """Check exact immutable publication and the last external acknowledgment."""
        db = self.store / "db"
        catalog, owner = expected(self.anchor, 1, 0)
        require((db / "log").read_bytes() == self.h.log and (db / "tip").read_bytes() == self.h.tips[-1],
                "journal or tip")
        require((db / "rxv.a").read_bytes() == catalog and
                (self.store / "owner/receipt").read_bytes() == owner, "base changed")
        require({p.name for p in db.iterdir()} == {"lock", "log", "tip", "rxv.a"} and
                {p.name for p in (self.store / "owner").iterdir()} == {"receipt"}, "unexpected member")
        require({p.name for p in self.witness.iterdir()} == {"floor"} and
                (self.witness / "floor").read_bytes() == self.floors[-1], "witness mismatch")


def provision_floor(lib, case, children=()):
    """The enclosing fixture root exists before the independent store and witness."""
    with directory(case.witness) as witness:
        require(lib.tiny_seed(witness, case.floors[0]), "seed floor")
    # Persist children first, then both names under the supplied fixture root.
    for path in (*children, case.store, case.witness, case.store.parent):
        with directory(path) as fd:
            require(lib.tiny_sync(fd), "provisioning barrier")


def check_path(lib, case, path, i):
    """Compare every wire, ordered key/value and root, then challenge range endpoints."""
    parts = capture(case.source, i, case.refs[i])
    path.verify(parts)
    rows = {}
    restore(parts[1], rows, False)
    keys = sorted(rows)
    require(keys, "empty signed map")
    absent = bytes([255]) * 31
    require(absent not in rows, "missing empty interval")
    mid = len(keys) // 2
    pos = bisect_left(keys, absent)
    # Include both endpoints of an interior interval and distinguish absence.
    for low, high, first, past in ((keys[0], keys[-1], 0, len(keys)), (keys[mid], keys[mid], mid, mid+1),
                                   (keys[1], keys[-2], 1, len(keys)-1), (absent, absent, pos, pos)):
        span = (c.c_uint64 * 2)()
        require(lib.tiny_range(path.path, path.rows, len(keys), low, high, span), "range failed")
        require(tuple(span) == (first, past), "range bounds")
        actual = [(bytes(r.key), c.string_at(r.data, r.length)) for r in path.rows[first:past]]
        require(actual == [(k, rows[k]) for k in keys[first:past]], "range rows")


def cold(lib, case):
    """Admit the final receipt under the gate in a fresh process without writer handles."""
    case.check_disk()
    trial = c.create_string_buffer(lib.rx_suffix_size())
    path = PathBuffer(lib, case.h.versions)
    with directory(case.store) as parent, directory(case.store / "owner") as owner, directory(case.witness) as witness:
        require(lib.tiny_floor(witness, case.floors[-1]), "cold floor")
        reader = lib.tiny_reader(trial, parent, owner, case.floors[-1])
        require(reader, "cold admission")
        # Keep the gate until all independent comparisons complete.
        try:
            # Reverse order forces reconstruction of each checkpoint path.
            for i in reversed(range(case.n)):
                path.recover(reader, i)
                path.materialize()
                check_path(lib, case, path, i)
        # Reader and gate are checked even on oracle disagreement.
        finally:
            require(lib.tiny_close(trial), "reader close")


def publish(lib, case):
    """Count only new durable writes followed by successful external advancement."""
    case.seed(lib)
    before = case.base_files()
    handle = c.create_string_buffer(lib.rx_session_size())
    writes = 0
    with directory(case.store) as parent, directory(case.witness) as witness:
        live = False
        # A failed witness operation can leave the engine open.
        try:
            # Keep the independent packet intact until the floor has replaced it.
            for i in range(1, case.n):
                packet = case.packet(i)
                require(lib.tiny_intent(witness, packet, len(packet)), "intent publication")
                out = c.create_string_buffer(636)
                work = (c.c_uint64 * 10)()
                args = packet, len(packet), out, work
                # Only the first packet opens the exclusive writer.
                live = lib.rx_session_open(handle, parent, *args) if i == 1 else lib.rx_session_submit(handle, *args)
                require(live and work[8] == 1 and bytes(out) == case.floors[i], ("new write", case.name, i))
                require(lib.tiny_advance(witness, case.floors[i], out), "floor publication")
                writes += work[8]
        # An admitted failed submit already consumed its own handle.
        finally:
            # Finish only a writer that still owns the gate.
            if live:
                require(lib.rx_session_finish(handle), "writer finish")
    require(case.base_files() == before, "base replacement")
    require(writes == case.n - 1, "wrong insert count")
    case.check_disk()
    return writes


def controls(lib, source, folder):
    """Stop either side of the final store response and refuse a damaged final intent."""
    # Each outcome starts on a separate copy of the exact accepted prefix.
    for cut in ("intent", "store", "malformed"):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            case = Tiny(source, Path(tmp), "fallback")
            case.seed(lib)
            i = case.n - 1
            db = case.store / "db"
            # Stage an independently known prefix ending just before the last block.
            end = int.from_bytes(case.h.tips[i][109:117], "little")
            (db / "log").write_bytes(case.h.log[:end])
            (db / "tip").write_bytes(case.h.tips[i])
            (case.witness / "floor").write_bytes(case.floors[i-1])
            packet = case.packet(i)
            # Retain exactly the malformed bytes on a refused dispatch.
            if cut == "malformed":
                packet = flip(packet, -1)
            handle = c.create_string_buffer(lib.rx_session_size())
            with directory(case.store) as parent, directory(case.witness) as witness:
                require(lib.tiny_intent(witness, packet, len(packet)), "cut intent")
                # Malformed dispatch must fail without modifying the store.
                if cut == "malformed":
                    with unchanged(case.store):
                        call(lib, handle, packet, parent, reject=True)
                        expired(lib, handle, packet, parent)
                # The engine response alone cannot release the caller's floor.
                elif cut == "store":
                    actual = c.create_string_buffer(636)
                    counters = (c.c_uint64 * 10)()
                    require(lib.rx_session_open(handle, parent, packet, len(packet), actual, counters), "cut open")
                    require(lib.rx_session_finish(handle), "cut finish")
                    require(counters[8] == 1 and bytes(actual) == case.floors[i], "cut write")
                require(not lib.tiny_intent(witness, packet, len(packet)), "replaced outstanding intent")
                require((case.witness / "floor").read_bytes() == packet, "advanced without acknowledgment")
                # The exact outstanding valid intent alone may reconcile the result.
                if cut != "malformed":
                    retained = (case.witness / "floor").read_bytes()
                    retry = c.create_string_buffer(lib.rx_session_size())
                    response = c.create_string_buffer(636)
                    work = (c.c_uint64 * 10)()
                    require(lib.rx_session_open(retry, parent, retained, len(retained), response, work), "retry")
                    require(lib.rx_session_finish(retry), "retry finish")
                    require(work[8] == int(cut == "intent") and bytes(response) == case.floors[i], "retry outcome")
                    with unchanged(case.witness):
                        require(not lib.tiny_advance(witness, case.floors[i], flip(bytes(response), -1)),
                                "advanced wrong receipt")
                    require(lib.tiny_advance(witness, case.floors[i], response), "retry advancement")
                    case.check_disk()


def main():
    """Run the full fork and independent family matrix without collecting timings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--reader", nargs=3)
    args = parser.parse_args()
    # Workers reconstruct expected bytes independently of the writer process.
    if args.reader:
        library, root, name = args.reader
        cold(bind(c.CDLL(library)), Tiny(args.source, Path(root), name))
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        lib = bind(build(folder, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        controls(lib, args.source, folder)
        total = 0
        # The deduplicated history is a separate fork check, never a throughput sample.
        for name in ("combined", *sorted(manifest(args.source))):
            with tempfile.TemporaryDirectory(dir=folder) as target:
                case = Tiny(args.source, Path(target), name)
                written = publish(lib, case)
                checkpoints = sum(v.target[-1] == 0 for v in case.h.versions[1:])
                print(name, case.n, written, checkpoints, flush=True)
                # Count the common first transition once per independent family store.
                if name != "combined":
                    total += written
                del case
                subprocess.run([sys.executable, "-B", __file__, args.source, "--reader", lib._name,
                                target, name], check=True, close_fds=True)
        require(total == 1000, "missing signed transitions")
        print("verified signed session", args.level, total)


# Run only on an explicit offline request.
if __name__ == "__main__":
    main()
