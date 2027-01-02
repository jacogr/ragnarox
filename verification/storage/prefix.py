#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check native verified-prefix recovery against an independent byte oracle."""

import argparse
from collections import defaultdict
from contextlib import contextmanager
import ctypes as c
from dataclasses import dataclass
import json
from pathlib import Path
import tempfile

from growth import capture, combine, receipt
from incremental import BUILD, FULL, PROFILE, PathBuffer, digest, native_bridge, opened, plan, require
from incremental_faults import check, fixture


def build(out, level, source=Path(__file__).with_suffix(".xlls"), *, flags=()):
    """Compile the real RXD1 writer, catalog reader and selected path verifier together."""
    return bind_prefix(native_bridge(out, level, source, flags=flags))


def bind_prefix(lib):
    """Reuse the exact replay ABI in a fresh process."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_receipt.argtypes = [ptr, ptr, c.c_bool, ptr]
    lib.rx_receipt.restype = None
    lib.rx_prefix_size.restype = size
    lib.rx_prefix.argtypes = [ptr, ptr, c.c_int, ptr, ptr, ptr, ptr, ptr, c.c_bool,
                              ptr, size, ptr, size, ptr, size, ptr, size, ptr]
    lib.rx_prefix.restype = c.c_bool
    return lib


def le(n):
    """Use the journal's fixed-width little-endian lengths."""
    return n.to_bytes(8, "little")


def tip(identity, generation, end, previous, payload):
    """Rebuild the complete RXT1 chain independently of the native writer."""
    raw = b"RXT1" + identity + le(generation) + le(end) + previous + digest(payload)
    return raw + digest(raw)


@dataclass(frozen=True)
class Receipt:
    """Keep these bytes outside the replaceable catalog and database."""

    floor: bytes
    commitment: bytes


class History:
    """Prepare expected entries solely from accepted fixture data."""

    def __init__(self, directory, versions, records, parents, profile, *, instance=digest(b"instance")):
        """Derive exact owner tips, catalog locations and immutable mutation bytes."""
        self.directory, self.versions = directory, versions
        require(len(instance) == 32, "instance width")
        self.identity = instance + versions[0].target[:32] + profile + bytes(1)
        self.tips = [tip(self.identity, 0, 0, bytes(32), b"")]
        self.initial = Receipt(self.tips[0], bytes(32))
        self.entries, self.rows = [], []
        self.log = bytearray()
        # The owner never learns commitments from the candidate log.
        for i, (v, data, parent) in enumerate(zip(versions, records, parents, strict=True)):
            require(len(parent) == 32 and len(data) == v.size, "invalid owner fixture")
            entry = v.target + parent + digest(data) + le(v.size)
            self.entries.append(entry)
            self.rows.append(entry + le(len(self.log) + 262))
            payload = bytes(1) + le(32) + v.target[:32] + le(v.size) + data
            end = len(self.log) + 213 + len(payload)
            self.tips.append(tip(self.identity, i + 1, end, self.tips[-1][-32:], payload))
            self.log.extend(self.tips[-1] + payload)

    def publish(self, lib, records):
        """Compare every native publication with the independent oracle."""
        path = PathBuffer(lib, self.versions)
        space = len(self.versions), len(self.log)
        with opened(lib, True, True, self.directory, self.identity, self.versions,
                    defaultdict(list), space=space) as run:
            # Include branch switches and every intermediate writer tip.
            for i, data in enumerate(records):
                path.publish(run, i, data)
                require(receipt(lib, run) == self.tips[i + 1], "writer receipt mismatch")
        require((self.directory / "db/log").read_bytes() == self.log, "writer bytes mismatch")
        require((self.directory / "db/tip").read_bytes() == self.tips[-1], "writer tip mismatch")

    @contextmanager
    def recover(self, lib, count, owner, cache=None, *, observed=None, history=None, identity=None,
                capacity=None, size=None, refuse=False):
        """Keep the private descriptor, pin and catalog live until the last native read."""
        selected = self.tips[count]
        # Earlier cuts model a stopped writer with uncommitted tail bytes.
        if observed is None:
            observed = (self.directory / "db/tip").read_bytes() if count == len(self.versions) else selected
        identity = self.identity if identity is None else identity
        history = b"".join(self.entries[:count]) if history is None else history
        expected = b"RXV1" + selected + b"".join(self.rows[:count])
        require(len(identity) == 97 and len(observed) == len(owner.floor) == len(selected) == 213
                and len(owner.commitment) == 32, "invalid fixed-width ABI")
        run = c.create_string_buffer(lib.rx_run_size())
        pin = c.create_string_buffer(lib.rx_prefix_size())
        scratch = c.create_string_buffer(max(v.size for v in self.versions) + 49 if capacity is None else capacity)
        out = c.create_string_buffer(len(expected) if size is None else size)
        commitment = c.create_string_buffer(32)
        saved = cache or b""
        with (self.directory / "db/log").open("rb") as file:
            ok = lib.rx_prefix(run, pin, file.fileno(), identity, owner.floor, selected, observed,
                               owner.commitment, cache is not None, saved, len(saved), history, len(history),
                               scratch, len(scratch), out, len(out), commitment)
            # A failed open cannot issue a replacement receipt or expose a reader.
            if refuse:
                require(not ok and not any(bytes(commitment)) and not any(bytes(run))
                        and not any(bytes(pin)), "failed admission published state")
                yield None
                return
            require(ok and bytes(out) == expected, "catalog mismatch")
            require(bytes(commitment) == digest(expected), "wrong catalog commitment")
            c.memset(scratch, 0x55, len(scratch))
            del scratch
            yield run, bytes(out), Receipt(selected, bytes(commitment))

    def reject(self, *args, **kwargs):
        """Exercise a negative control without swallowing host failures."""
        with self.recover(*args, refuse=True, **kwargs):
            pass


def flip(data, index):
    """Change one byte while preserving every declared length."""
    damaged = bytearray(data)
    damaged[index] ^= 1
    return bytes(damaged)


def interrupted(lib, h, owner, saved, latest, new_owner):
    """Stop before rename, after rename and after the external receipt advances."""
    current = h.directory / "catalog"
    pending = h.directory / "pending"
    current.write_bytes(saved)
    pending.write_bytes(latest[:-1])
    n = len(h.versions)
    # A torn temporary file cannot replace the last acknowledged catalog.
    with h.recover(lib, n, owner, current.read_bytes()):
        pass
    pending.write_bytes(latest)
    pending.replace(current)
    # New bytes with the old receipt must fail until explicitly discarded.
    h.reject(lib, n, owner, current.read_bytes())
    current.unlink()
    with h.recover(lib, n, owner) as (_, rebuilt, rebuilt_owner):
        require((rebuilt, rebuilt_owner) == (latest, new_owner), "fallback changed history")
    current.write_bytes(rebuilt)
    # Only the external owner can acknowledge the replacement.
    with h.recover(lib, n, rebuilt_owner, current.read_bytes(), capacity=0):
        pass
    h.reject(lib, n, rebuilt_owner, saved)
    h.reject(lib, n - 1, rebuilt_owner)


def controls(lib, directory):
    """Exercise exact floors, suffix validation, equal-root forks and deferred damage."""
    versions, records, states = fixture()
    parents = [bytes(32)] + [versions[v.path[-2]].target[:32] for v in versions[1:]]
    h = History(directory, versions, records, parents, PROFILE)
    h.publish(lib, records)
    n = len(versions)
    path = PathBuffer(lib, versions)
    # Model each earlier observed tip over a file with later staging bytes.
    for cut in range(n + 1):
        with h.recover(lib, cut, h.initial) as (_, saved, owner):
            pass
        capacity = max((v.size + 49 for v in versions[cut:]), default=0)
        with h.recover(lib, n, owner, saved, capacity=capacity) as (run, latest, new_owner):
            # Visit both equal-root siblings and their distinct descendants.
            for i in (4, 3, 2, 1, 0):
                check(path, run, i, states)
        # One byte below the largest remaining mutation must fail.
        if capacity:
            h.reject(lib, n, owner, saved, capacity=capacity - 1)
        with h.recover(lib, n, owner) as (_, replayed, fallback):
            require((latest, new_owner) == (replayed, fallback), "unequal recovery")
    with h.recover(lib, 2, h.initial) as (_, saved, owner):
        pass
    interrupted(lib, h, owner, saved, latest, new_owner)
    h.reject(lib, n, owner, saved, observed=h.tips[-2])
    h.reject(lib, n - 1, owner, saved, observed=h.tips[-1])
    h.reject(lib, n, owner, saved, identity=flip(h.identity, 0))
    h.reject(lib, n, owner, saved, size=len(latest) - 1)
    h.reject(lib, n, Receipt(flip(owner.floor, -1), owner.commitment))
    h.reject(lib, n, Receipt(owner.floor, flip(owner.commitment, 0)), saved)
    # Missing and present-but-empty caches are distinct decisions.
    for bad in (b"", saved[:-1], saved + b"x", flip(saved, 4), flip(saved, -1)):
        h.reject(lib, n, owner, bad)
    # Even a resealed malformed location cannot bypass the owner manifest.
    bad = flip(saved, -1)
    h.reject(lib, n, Receipt(owner.floor, digest(bad)), bad)
    history = b"".join(h.entries)
    # Refuse substituted siblings, missing parents, altered depths and partial entries.
    for bad in (history[:-1], history + b"x", flip(history, 32), flip(history, 169 * 3 + 97),
                flip(history, 169 * 2 + 96), history[:338] + h.entries[1] + history[507:]):
        h.reject(lib, n, owner, saved, history=bad)
    log = directory / "db/log"
    # Check the on-disk boundary, successor header, payload and committed length.
    for bad in (flip(h.log, len(records[0]) + 262), flip(h.log, int.from_bytes(owner.floor[109:117], "little")),
                flip(h.log, -1), h.log[:-1]):
        log.write_bytes(bad)
        h.reject(lib, n, owner, saved)
    # A self-consistent suffix for a different accepted value is still inadmissible.
    alternate = History(directory, versions, records[:-1] + [flip(records[-1], -1)], parents, PROFILE)
    log.write_bytes(alternate.log)
    alternate.reject(lib, n, owner, saved, observed=alternate.tips[-1], history=history)
    log.write_bytes(flip(h.log, 262))
    h.reject(lib, n, owner)
    # Prefix values are checked lazily. Reading a damaged value fences this pin.
    with h.recover(lib, n, owner, saved) as (run, _, _):
        # Restoring bytes after the failure must not revive the same reader.
        for _ in range(2):
            # Request genesis first with damaged bytes and then with a fenced pin.
            try:
                path.recover(run, 0)
            # Only a failed genesis get proves refusal. Setup errors would mask a bad read.
            except ValueError as error:
                require(error.args == (("get", 0),), "unexpected path failure")
            # Success would expose damaged data or allow reuse without reopening.
            else:
                raise ValueError("damaged or fenced read succeeded")
            log.write_bytes(h.log)
    with h.recover(lib, n, owner, saved) as (run, _, _):
        check(path, run, 0, states)


def accepted(lib, directory, source, full):
    """Check selected native paths against independent signed STF captures."""
    families = json.loads((source / "records.json").read_text())
    groups = [(k, {k: v}) for k, v in families.items()] if full else [("tiny", families)]
    # Tiny crosses a checkpoint and Full includes both sibling paths.
    for name, group in groups:
        root = directory / name
        root.mkdir()
        refs = combine(source, group, 4 if full else 10)
        require(len(refs) == (5 if full else 79), "incomplete accepted fixture")
        versions = plan(source, refs, 8, root, capture)
        records = [(root / str(i)).read_bytes() for i in range(len(refs))]
        parents = [capture(source, i, ref)[0][:32] for i, ref in enumerate(refs)]
        h = History(root, versions, records, parents, FULL if full else PROFILE)
        h.publish(lib, records)
        path = PathBuffer(lib, versions)
        with h.recover(lib, 3 if full else 9, h.initial) as (_, saved, owner):
            pass
        # Both routes reconstruct every exact wire, ordered map and Python trie root.
        for cache in (saved, None):
            with h.recover(lib, len(refs), owner, cache) as (run, _, _):
                # Restore each path independently of previously touched siblings.
                for i, ref in enumerate(refs):
                    path.recover(run, i)
                    path.materialize()
                    path.verify(capture(source, i, ref))


def main():
    """Run offline controls with optional accepted Tiny and Full inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = build(root, "-O" + args.level)
        controls(lib, root)
        # Keep each store identity private to its own test directory.
        if args.tiny:
            accepted(lib, root, args.tiny, False)
        # The two Full anchors must never share a store.
        if args.full:
            accepted(lib, root, args.full, True)
    print("verified prefix controls passed", "-O" + args.level)


# No compilation or fixture publication occurs on import.
if __name__ == "__main__":
    main()
