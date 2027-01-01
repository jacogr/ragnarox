#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify a full offline identity copy without retiring either store."""

import argparse
from contextlib import contextmanager
import ctypes as c
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from growth import capture, combine
from incremental import BUILD, FULL, PROFILE, PathBuffer, bind_path, digest, plan, require, tree
from incremental_faults import fixture
from prefix import History, bind_prefix, build, flip
from prefix_pair import attempt, bind, directory, expected, locked, prepare
from retention_plan import compare, frozen
from writer_restart import inputs


def native(lib):
    """Bind the copy, retention and fresh-process verification paths."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_retention.argtypes = [ptr, ptr, ptr, size, ptr, size, ptr, size, ptr, size]
    lib.rx_retention.restype = lib.rx_copy_create.restype = lib.rx_copy_range.restype = c.c_bool
    lib.rx_copy_create.argtypes = [c.c_int, ptr, ptr]
    lib.rx_copy_range.argtypes = [ptr] * 9 + [size, ptr, size, ptr, size]
    return bind(bind_path(bind_prefix(lib)))


def inventory(root):
    """Include every source file, directory identity, link count and byte commitment."""
    result = {}
    # Do not follow a substituted member when collecting failure evidence.
    for path in [root, *sorted(root.rglob("*"))]:
        info = path.lstat()
        content = digest(path.read_bytes()) if stat.S_ISREG(info.st_mode) else None
        result[str(path.relative_to(root))] = (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, content)
    return result


@contextmanager
def unchanged(root):
    """Compare the original store even on refusal or worker death."""
    before = inventory(root)
    # A rejected copy is subject to the same preservation rule as a good one.
    try:
        yield
    # Never let an expected refusal hide a change to the original files.
    finally:
        require(inventory(root) == before, "source changed")


def isolated(source, destination):
    """Under trusted private parents, require distinct real sibling directories."""
    require(source.parent.resolve() == destination.parent.resolve(), "different parents")
    seen = set()
    # Check directory identities before even creating the destination owner.
    for path in (source, source / "db", source / "owner", destination):
        info = path.lstat()
        key = info.st_dev, info.st_ino
        require(stat.S_ISDIR(info.st_mode) and key not in seen, "directory alias")
        seen.add(key)
    require(not any(destination.iterdir()), "occupied destination")
    require(set(p.name for p in source.iterdir()) == {"db", "owner"}, "unknown source entry")
    # Reject unexpected staging, symlinks and external hard links before writing.
    for name, members in (("db", {"lock", "log", "tip", "rxv.a", "rxv.b"}), ("owner", {"receipt"})):
        paths = list((source / name).iterdir())
        require({p.name for p in paths} == members, "incomplete source")
        # Require ordinary singly linked files throughout both namespaces.
        for path in paths:
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "aliased source file")


class Case:
    """Derive both independent chains from fixtures, never from a copied catalog."""

    def __init__(self, source, destination, instance, name, captures):
        """Keep capture staging and oracle allocations outside the native copier."""
        self.states = None
        # The synthetic siblings have equal roots and distinct signed parents.
        if name == "fork":
            versions, records, self.states = fixture()
            self.parents, self.slots = [0, 0, 0, 1, 2], [0, 2, 2, 5, 6]
            hashes = [bytes(32)] + [versions[j].target[:32] for j in self.parents[1:]]
            profile = PROFILE
        # Signed Tiny crosses checkpoints. Each Full family has a distinct anchor.
        else:
            families = json.loads((captures / "records.json").read_text())
            full = name != "tiny"
            group = {name: families[name]} if full else families
            self.refs = combine(captures, group, 4 if full else 10)
            self.captures = captures
            require(len(self.refs) == (5 if full else 79), "incomplete signed history")
            with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
                versions = plan(captures, self.refs, 8, Path(tmp), capture)
                records = [(Path(tmp) / str(i)).read_bytes() for i in range(len(versions))]
            headers = [capture(captures, i, ref)[4] for i, ref in enumerate(self.refs)]
            hashes = [header[:32] for header in headers]
            positions = {v.target[:32]: i for i, v in enumerate(versions)}
            self.parents = [0] + [positions[key] for key in hashes[1:]]
            self.slots = [int.from_bytes(header[96:100], "little") for header in headers]
            profile = FULL if full else PROFILE
        self.records = records
        self.old = History(source, versions, records, hashes, profile)
        self.new = History(destination, versions, records, hashes, profile, instance=instance)
        self.n = len(versions)
        self.cut = self.n - 2
        self.capacity = max(v.size for v in versions) + 49

    def inspect(self, lib, h, gate, verify_paths):
        """Authenticate both generations, archive obligations and the full physical prefix."""
        root = h.directory
        require((root / "db/log").stat().st_size == len(h.log), "unexpected log extent")
        pair = frozen(lib, h, self.cut)
        require((root / "db/rxv.a").read_bytes() == pair[0][0]
                and (root / "db/rxv.b").read_bytes() == pair[1][0]
                and (root / "owner/receipt").read_bytes() == pair[1][1], "mixed owner")
        snapshot, flags = compare(lib, h, pair, self.parents, self.slots, self.n - 1, self.n - 1, archive=3)
        require(all(mask & 35 == 35 for mask in flags), "incomplete archive")
        with attempt(lib, root, inputs(h, self.n), pair[1][1], writer=gate) as (run, catalog, ack):
            require((catalog, ack) == pair[1], "current pair mismatch")
            # Verify every requested fork after fresh admission.
            if verify_paths:
                self.paths(lib, h, run, reversed(range(self.n)))
        # Independently visit earlier forks under the earlier receipt boundary.
        if verify_paths:
            order = list(range(0, self.cut, 2)) + list(range(1, self.cut, 2))
            with h.recover(lib, self.cut, h.initial) as (run, _, _):
                self.paths(lib, h, run, order)
        return snapshot, flags

    def paths(self, lib, h, run, order):
        """Compare every signed wire, ordered map and reconstructed root."""
        path = PathBuffer(lib, h.versions)
        # Reconstruct each path without recycling the previous branch.
        for i in order:
            path.recover(run, i)
            path.materialize()
            # Synthetic records have a fixed 65-byte wire after the length byte.
            if self.states is not None:
                rows = [(bytes(r.key), c.string_at(r.data, r.length)) for r in path.rows[:len(self.states[i])]]
                require(rows == sorted(self.states[i].items()), "fork state")
                require(tree(dict(rows))[0] == h.versions[i].target[32:64], "fork root")
                require(c.string_at(path.wire.data, path.wire.length) == self.records[i][38:103], "fork wire")
            # Compare signed histories to the original accepted captures.
            else:
                path.verify(capture(self.captures, i, self.refs[i]))

    def mapping(self, headers):
        """Pair full headers and one identical address row per retained publication."""
        require(len(headers) == 426 * self.n, "mapping size")
        receipts = b"".join(expected(h, n, slot)[1] for h in (self.old, self.new)
                            for slot, n in enumerate((self.cut, self.n)))
        return receipts + b"".join(headers[426*i:426*(i+1)] + row for i, row in enumerate(self.old.rows))

    def check_mapping(self, mapping):
        """Require complete ordered coverage, independent header pairs and equal locations."""
        headers = b"".join(a + b for a, b in zip(self.old.tips[1:], self.new.tips[1:], strict=True))
        require(self.old.rows == self.new.rows and mapping == self.mapping(headers), "wrong copy mapping")

    def copy(self, lib, stop=0, capacity=None):
        """Create a fresh destination and stream the two acknowledged intervals."""
        old, new = self.old, self.new
        isolated(old.directory, new.directory)
        capacity = self.capacity if capacity is None else capacity
        require(self.capacity <= capacity <= 4194304 and 2 <= self.n <= 1024, "copy capacity")
        with locked(lib, old.directory) as src:
            self.inspect(lib, old, src, False)
            with directory(new.directory) as parent:
                require(lib.rx_copy_create(parent, old.identity, new.identity), "destination identity")
            (new.directory / "owner").mkdir(mode=0o700)
            with locked(lib, new.directory) as dst:
                headers = bytearray()
                ack = bytes(282)
                # The earlier owner is fully acknowledged before writing the suffix.
                for slot, (start, end) in enumerate(((0, self.cut), (self.cut, self.n))):
                    count = end - start
                    mapped = c.create_string_buffer(426 * count)
                    rows = b"".join(old.entries[start:end])
                    scratch = c.create_string_buffer(capacity)
                    require(lib.rx_copy_range(src, dst, old.identity, new.identity, old.tips[start],
                                              new.tips[start], old.tips[end], new.tips[end], rows, len(rows),
                                              scratch, capacity, mapped, 2 * count), "stream copy")
                    headers.extend(bytes(mapped))
                    del scratch, mapped
                    # A complete journal without its final receipt is still incomplete.
                    if slot == 1 and stop == 2:
                        os._exit(77)
                    with attempt(lib, new.directory, inputs(new, end), ack, writer=dst, publish=True,
                                 bootstrap=slot == 0) as (_, catalog, ack):
                        require((catalog, ack) == expected(new, end, slot), "copy receipt")
                    # An earlier receipt cannot authorize the complete mapping.
                    if slot == 0 and stop == 1:
                        os._exit(77)
        return self.mapping(headers)


def worker(args):
    """Recover without inherited descriptors or a source path in the verifier."""
    library, name, instance, destination = args.worker
    lib = native(c.CDLL(library))
    case = Case(args.source, Path(destination), bytes.fromhex(instance), name, args.captures)
    # A copy worker returns only candidate metadata after both publications close.
    if args.source:
        sys.stdout.buffer.write(case.copy(lib, args.stop))
        return
    mapping = sys.stdin.buffer.read()
    case.check_mapping(mapping)
    with locked(lib, case.new.directory) as gate:
        case.inspect(lib, case.new, gate, True)
    sys.stdout.buffer.write(digest(mapping))


def reject(case, lib, reason, **options):
    """Assert a specific refusal and check both trees even after exceptions."""
    with unchanged(case.old.directory), unchanged(case.new.directory):
        # A different host failure cannot count as a successful negative control.
        try:
            case.copy(lib, **options)
        # Match the intended admission boundary.
        except ValueError as error:
            require(str(error) == reason, (error, reason))
            return
    raise RuntimeError("unexpected copy")


def controls(lib, case, root):
    """Use disposable variants for damaged inputs, never the original files."""
    source = case.old.directory
    target = case.new.directory
    case.new.directory = source
    reject(case, lib, "directory alias")
    alias = root / "alias"
    alias.symlink_to(source.resolve(), target_is_directory=True)
    case.new.directory = alias
    reject(case, lib, "directory alias")
    case.new.directory = target
    reject(case, lib, "copy capacity", capacity=case.capacity - 1)
    original = case.new.identity
    # Changing the genesis or profile cannot create a generation of this history.
    for bad in (case.old.identity, flip(original, 32), flip(original, 64)):
        case.new.identity = bad
        reject(case, lib, "destination identity")
    case.new.identity = original
    # Every variant starts with a separate copy of the exact source fixture.
    for fault in ("linked", "occupied", "owner", "catalog", "sibling", "tail"):
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            src, dst = Path(tmp) / "source", Path(tmp) / "target"
            shutil.copytree(source, src)
            dst.mkdir()
            case.old.directory, case.new.directory = src, dst
            log = src / "db/log"
            # A link outside the target is still an alias of the source.
            if fault == "linked":
                os.link(log, Path(tmp) / "linked")
                reject(case, lib, "aliased source file")
            # Refuse even a single preexisting entry in the new namespace.
            elif fault == "occupied":
                os.link(log, dst / "log")
                reject(case, lib, "occupied destination")
            # Never infer the current owner from the newest catalog.
            elif fault == "owner":
                (src / "owner/receipt").write_bytes(b"")
                reject(case, lib, "mixed owner")
            # Preserve the independently acknowledged earlier slot.
            elif fault == "catalog":
                (src / "db/rxv.a").write_bytes(expected(case.old, case.n, 1)[0])
                reject(case, lib, "mixed owner")
            # Damage a sibling outside the final selected path.
            elif fault == "sibling":
                log.write_bytes(flip(log.read_bytes(), int.from_bytes(case.old.tips[2][109:117], "little") - 1))
                reject(case, lib, "catalog mismatch")
            # A stopped source may not silently lose surplus bytes.
            else:
                log.write_bytes(log.read_bytes() + b"x")
                reject(case, lib, "unexpected log extent")
    case.old.directory, case.new.directory = source, target


def exercise(lib, root, name, captures=None):
    """Preserve both source generations through failures and fresh recovery."""
    base = root / name
    base.mkdir()
    source, target = base / "source", base / "destination"
    source.mkdir()
    target.mkdir()
    case = Case(source, target, os.urandom(32), name, captures)
    h = case.old
    selected = prepare(lib, h, case.records, case.cut)
    old = expected(h, case.cut, 0)[1]
    with attempt(lib, source, selected, old, publish=True) as (_, catalog, ack):
        require((catalog, ack) == expected(h, case.n, 1), "source provisioning")
    with unchanged(source):
        with locked(lib, source) as gate:
            case.inspect(lib, h, gate, True)
        # Corrupt only synthetic variants.
        if name == "fork":
            controls(lib, case, base)
        interrupted = []
        # Kill independent workers at both publication boundaries.
        for stop in (1, 2, 0):
            dst = base / f"interrupted-{stop}" if stop else target
            # Every attempt receives its own empty directory and fresh identity.
            if stop:
                dst.mkdir()
            instance = os.urandom(32) if stop else case.new.identity[:32]
            command = [sys.executable, "-B", __file__, "--worker", lib._name, name, instance.hex(), dst]
            # The original accepted captures are independent of both databases.
            if captures:
                command.extend(["--captures", captures])
            with unchanged(source):
                job = subprocess.run(command + ["--source", source, "--stop", str(stop)],
                                     stdout=subprocess.PIPE, close_fds=True)
            # Inspect the exact incomplete generation and require absent output.
            if stop:
                require(job.returncode == 77 and not job.stdout, "unexpected worker death")
                trial = Case(None, dst, instance, name, captures).new
                count = case.cut if stop == 1 else case.n
                end = int.from_bytes(trial.tips[count][109:117], "little")
                require((dst / "db/tip").read_bytes() == trial.tips[count]
                        and (dst / "db/log").read_bytes() == trial.log[:end]
                        and (dst / "db/rxv.a").read_bytes() == expected(trial, case.cut, 0)[0]
                        and (dst / "owner/receipt").read_bytes() == expected(trial, case.cut, 0)[1]
                        and not (dst / "db/rxv.b").exists(), "unexpected interruption state")
                interrupted.append(sum(p.stat().st_size for p in dst.rglob("*") if p.is_file()))
                continue
            require(job.returncode == 0, "copy worker failed")
            mapping = job.stdout
            case.check_mapping(mapping)
            verified = subprocess.run(command, input=mapping, stdout=subprocess.PIPE, close_fds=True, check=True)
            require(verified.stdout == digest(mapping), "missing independent verification")
        tail = mapping[-1206:]
        # A partial, duplicated, reordered or substituted mapping cannot certify a copy.
        for bad in (mapping[:-603], mapping + mapping[-603:], mapping[:-1206] + tail[603:] + tail[:603],
                    flip(mapping, 0), flip(mapping, -1)):
            # Compare the entire mapping before accepting any prefix.
            try:
                case.check_mapping(bad)
            # Each changed table must fail the exact oracle comparison.
            except ValueError:
                continue
            raise RuntimeError("accepted wrong mapping")
        with locked(lib, source) as gate:
            case.inspect(lib, h, gate, True)
        require((target / "db/log").read_bytes() == case.new.log, "wrong target bytes")
        sizes = [sum(p.stat().st_size for p in store.rglob("*") if p.is_file()) for store in (source, target)]
        require(sizes[0] == sizes[1], "unexpected size change")
        print(name, "versions", case.n, "source/destination", *sizes, "log", len(h.log),
              "mutation", case.capacity, "mapping", len(mapping), "largest pending", len(catalog),
              "interrupted", *interrupted)


def main():
    """Run the private copy and separate admission worker with one native image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=4)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--captures", type=Path)
    parser.add_argument("--stop", type=int, choices=(0, 1, 2), default=0)
    args = parser.parse_args()
    # Workers must never build a replacement image.
    if args.worker:
        worker(args)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = native(build(root, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        exercise(lib, root, "fork")
        # Tiny crosses stride-eight checkpoints.
        if args.tiny:
            exercise(lib, root, "tiny", args.tiny)
        # Verify both Full genesis anchors independently.
        if args.full:
            # Each suite owns a separate signed history.
            for name in ("fallback", "ticket"):
                exercise(lib, root, name, args.full)
    print("verified generation copy", "-O" + args.level)


# Only the explicit offline driver may start a copy.
if __name__ == "__main__":
    main()
