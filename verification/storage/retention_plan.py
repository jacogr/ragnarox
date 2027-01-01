#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare native frozen retention decisions to independent ancestry walks."""

import argparse
import ctypes as c
import json
from pathlib import Path
import struct
import tempfile

from growth import capture, combine
from incremental import BUILD, FULL, PROFILE, Version, digest, encode, plan, require, tree
from incremental_faults import fixture
from prefix import History, build, flip, le
from prefix_pair import expected


def invoke(lib, pair, snapshot, count, reject=False):
    """Refused snapshots must leave the entire caller output untouched."""
    (previous, old), (latest, current) = pair
    require(len(old) == len(current) == 282, "owner ABI")
    out = c.create_string_buffer(count)
    ok = lib.rx_retention(old, current, previous, len(previous), latest, len(latest),
                          snapshot, len(snapshot), out, count)
    # Check the refusal separately from each positive row comparison.
    if reject:
        require(not ok and not any(bytes(out)), "unsafe partial plan")
    # A successful plan never promises removal of a current prefix row.
    else:
        require(ok and all(x & 128 for x in bytes(out)), "missing current prefix")
    return bytes(out)


def frozen(lib, h, floor, slot=0):
    """Replay two exact generations across the earlier acknowledged boundary."""
    n = len(h.versions)
    prior, latest = expected(h, floor, slot), expected(h, n, 1 - slot)
    with h.recover(lib, floor, h.initial) as (_, earlier, receipt):
        require(earlier == prior[0], "earlier replay mismatch")
    with h.recover(lib, n, receipt) as (_, current, _):
        require(current == latest[0], "current replay mismatch")
    return (earlier, prior[1]), (current, latest[1])


def ancestors(parents, index):
    """Follow a single verified lineage through genesis."""
    # The fixture order makes every non-genesis parent strictly earlier.
    while index:
        yield index
        index = parents[index]
    yield 0


def compare(lib, h, pair, parents, slots, best, final, windows=(0, 0), archive=0, holds=None, pins=None):
    """Compute each dependency from direct ancestor membership and original fixture paths."""
    holds, pins = holds or {}, pins or {}
    n = len(parents)
    floor = (len(pair[0][0]) - 217) // 177
    snapshot = pair[0][1][-32:] + pair[1][1][-32:] + struct.pack("<QQQQB", best, final, *windows, archive)
    rows, replay, dependencies = [], set(), set()
    # Resolve each outstanding replay route separately, including intersecting paths.
    for i, mask in holds.items():
        # Only unresolved branches extend the replay set to their anchor.
        if mask & 2:
            # Mark each ancestor through the stopping point.
            for j in ancestors(parents, i):
                replay.add(j)
                # Anchors remain required even where a checkpoint path goes further.
                if j == final or holds.get(j, 0) & 1:
                    break
    flags = bytearray(n)
    # Derive active membership without using the native forward propagation.
    for i, version in enumerate(h.versions):
        hold, pin = holds.get(i, 0), pins.get(i, 0)
        rows.append(version.target[:32] + struct.pack("<QIBBB", parents[i], slots[i], 255, hold, pin))
        active = final in ancestors(parents, i)
        mandatory = i == 0 or bool(hold) or active or i in replay
        age = slots[final] - slots[i]
        block = mandatory or bool((pin | archive) & 1) or age < windows[0]
        state = mandatory or bool((pin | archive) & 2) or age < windows[1]
        flags[i] = block + 2 * state + 4 * active + 8 * (i in replay) + 64 * (i < floor) + 128
        # The fixture already knows every checkpoint path independently.
        if state:
            dependencies.update(version.path[:-1])
    # An RXD1 record combines the signed wire and the state mutation.
    for i in range(n):
        flags[i] |= 16 * (i in dependencies)
        flags[i] |= 32 * bool(flags[i] & 19)
    snapshot += b"".join(rows)
    require(invoke(lib, pair, snapshot, n) == flags, "retention disagreement")
    return snapshot, flags


def controls(lib, root):
    """Exercise different obligations on equal-root siblings and their children."""
    versions, records, _ = fixture()
    parents, slots = [0, 0, 0, 1, 2], [0, 2, 2, 5, 6]
    hashes = [bytes(32)] + [versions[j].target[:32] for j in parents[1:]]
    h = History(root, versions, records, hashes, PROFILE)
    h.publish(lib, records)
    pair = frozen(lib, h, 3)
    base = (lib, h, pair, parents, slots, 4, 4)
    snapshot, flags = compare(*base)
    require(flags[1] == 192 and flags[2] == 240 and flags[3] == 128, "prefix vs logical coverage")
    # Independently vary every duty, evidence class and pin on the inactive branch.
    for bit in range(8):
        compare(*base, holds={3: 1 << bit})
    # Archive and pin presence are independent per payload.
    for mask in range(4):
        compare(*base, archive=mask)
        compare(*base, pins={3: mask})
    compare(*base, windows=(4, 5))
    compare(*base, windows=(5, 4))
    compare(*base, holds={1: 1, 3: 2, 4: 254}, pins={1: 3, 3: 2})
    compare(lib, h, frozen(lib, h, 4, 1), parents, slots, 4, 2, holds={3: 2})
    row = 97 + 47 * 3
    # Incomplete, stale, reordered, wrong parent, slot, policy or unknown obligations.
    for bad in (snapshot[:-1], snapshot + b"x", flip(snapshot, 0), flip(snapshot, 32),
                snapshot[:96] + bytes([4]) + snapshot[97:], flip(snapshot, row), flip(snapshot, row + 44),
                snapshot[:row + 46] + bytes([4]) + snapshot[row + 47:], snapshot[:64] + le(3) + snapshot[72:],
                snapshot[:row + 32] + le(2) + snapshot[row + 40:],
                snapshot[:row + 40] + bytes(4) + snapshot[row + 44:]):
        invoke(lib, pair, bad, 5, reject=True)
    invoke(lib, pair, snapshot, 4, reject=True)
    (previous, old), (latest, current) = pair
    # An inactive catalog alone is insufficient even if its bytes are exactly right.
    for bad in (((previous, bytes(282)), pair[1]), ((previous, flip(old, -1)), pair[1]),
                ((previous[:-1], old), pair[1]), (pair[0], (flip(latest, -1), current)),
                (expected(h, 2, 0), pair[1]), (pair[0], expected(h, 5, 0)), pair[::-1]):
        invoke(lib, bad, snapshot, 5, reject=True)
    # Even matching snapshot seals cannot authorize reuse of the same slot.
    same = (pair[0], expected(h, 5, 0))
    invoke(lib, same, old[-32:] + same[1][1][-32:] + snapshot[64:], 5, reject=True)


def boundary(lib, root):
    """Check exact capacity and refusal at one over the cap on a stride-eight chain."""
    versions, records, hashes = [], [], []
    empty = tree({})[0]
    # Give every empty state a distinct signed identity and checkpoint distance.
    for i in range(1025):
        parent = versions[-1].target[:32] if i else bytes(32)
        wire = parent + (empty if i else bytes(32)) + le(i)
        data = encode(wire, empty, i % 8, [])
        target = digest(wire) + empty + digest(wire) + bytes([i % 8])
        versions.append(Version(target, tuple(range(i - i % 8, i + 1)), len(data), 0, 0))
        records.append(data)
        hashes.append(parent)
    h = History(root, versions[:-1], records[:-1], hashes[:-1], PROFILE)
    h.publish(lib, records[:-1])
    pair = frozen(lib, h, 1000)
    parents = [0] + list(range(1023))
    snapshot, flags = compare(lib, h, pair, parents, list(range(1024)), 1023, 1023,
                              holds={1021: 16}, pins={1020: 2})
    require(flags[1015] == 128 and flags[1016] == 176, "checkpoint boundary")
    oversized = History(root, versions, records, hashes, PROFILE)
    extra = expected(oversized, 1025, 1)
    extended = snapshot[:32] + extra[1][-32:] + snapshot[64:]
    extended += versions[-1].target[:32] + struct.pack("<QIBBB", 1023, 1024, 255, 0, 0)
    invoke(lib, (pair[0], extra), extended, 1025, reject=True)


def accepted(lib, root, source, full):
    """Use actual signed parent hashes and slots with synthetic policy snapshots."""
    families = json.loads((source / "records.json").read_text())
    groups = [(k, {k: v}) for k, v in families.items()] if full else [("tiny", families)]
    # Separate Full anchors have independent histories and owner receipts.
    for name, group in groups:
        directory = root / name
        directory.mkdir()
        refs = combine(source, group, 4 if full else 10)
        n = len(refs)
        require(n == (5 if full else 79), "incomplete signed history")
        versions = plan(source, refs, 8, directory, capture)
        records = [(directory / str(i)).read_bytes() for i in range(n)]
        headers = [capture(source, i, ref)[4] for i, ref in enumerate(refs)]
        slots = [int.from_bytes(header[96:100], "little") for header in headers]
        hashes = [header[:32] for header in headers]
        positions = {v.target[:32]: i for i, v in enumerate(versions)}
        parents = [0] + [positions[key] for key in hashes[1:]]
        h = History(directory, versions, records, hashes, FULL if full else PROFILE)
        h.publish(lib, records)
        pair = frozen(lib, h, n - 1)
        compare(lib, h, pair, parents, slots, n - 1, n - 1)
        compare(lib, h, pair, parents, slots, n - 1, parents[-1], windows=(2, 1),
                holds={1: 1, 2: 2, n - 1: 128}, pins={2: 1, n - 2: 2})
        print(name, n, "signed versions verified")


def main():
    """Run the offline frozen planner at one optimization level."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = build(root, "-O" + args.level, Path(__file__).with_suffix(".xlls"))
        ptr, size = c.c_void_p, c.c_uint64
        lib.rx_retention.argtypes = [ptr, ptr, ptr, size, ptr, size, ptr, size, ptr, size]
        lib.rx_retention.restype = c.c_bool
        controls(lib, root)
        limit = root / "limit"
        limit.mkdir()
        boundary(lib, limit)
        # Test checkpoints and forks at signed Tiny scale.
        if args.tiny:
            accepted(lib, root, args.tiny, False)
        # Compare both Full fork controls.
        if args.full:
            accepted(lib, root, args.full, True)
    print("verified retention controls passed", "-O" + args.level)


# Keep the planner opt-in and separate from any live operator.
if __name__ == "__main__":
    main()
