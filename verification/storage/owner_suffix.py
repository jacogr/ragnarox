#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare native suffix reconstruction with independent accepted fixture rows."""

import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from incremental import BUILD, PROFILE, digest, require
from live_runs import fixture
from order_checks import costs
from prefix import History, flip, le
from prefix_pair import directory, expected, locked, prepare
from resume import bind, build, projected
from stream_writer import history


def native(lib):
    """The native entry takes only directory handles and independent RXU1 bytes."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_suffix_size.restype = size
    lib.rx_suffix.argtypes = [ptr, c.c_int, c.c_int, ptr, size, ptr, size, ptr]
    lib.rx_suffix.restype = c.c_bool
    return bind(lib)


def receipt(h, b, slot, rows=None, final=None, base=None):
    """Commit to chronological oracle entries without reading the candidate store."""
    base = expected(h, b, slot)[1] if base is None else base
    chain = digest(b"RXU1/base" + h.identity + base)
    ordered = h.rows[b:] if rows is None else rows
    # Ordinals start again at one after each selected base.
    for i, row in enumerate(ordered, 1):
        chain = digest(b"RXU1/row" + chain + le(i) + row)
    tip = h.tips[-1] if final is None else final
    return b"RXU1" + h.identity + base + tip + le(len(ordered)) + chain


def recover(lib, root, trusted, *, accept=False, capacity=181465):
    """No rejected operation can release output or modify the store."""
    trial = c.create_string_buffer(lib.rx_suffix_size())
    out = c.create_string_buffer(capacity)
    work = (c.c_uint64 * 7)()
    with unchanged(root), directory(root) as parent, directory(root / "owner") as owner:
        ok = lib.rx_suffix(trial, parent, owner, trusted, len(trusted), out, capacity, work)
    require(ok == accept, "unexpected suffix result")
    # Keep private scratch distinct from the committed comparison result.
    if not ok:
        require(not any(work) and not any(bytes(out)), "partial verification")
    return bytes(out), tuple(work)


def oracle(root, name, captures):
    """Select the original accepted histories, including an exact capacity prefix."""
    # The ordinary fixture generator covers both signed profiles and the fork.
    if name != "capacity":
        case = history(root, name, captures)
        return case.old, case.records
    case = fixture(root)
    records = case.records[:1024]
    parents = [entry[97:129] for entry in case.old.entries[:1024]]
    return History(root, case.old.versions[:1024], records, parents, PROFILE), records


def worker(args):
    """Construct the differential oracle only after checked native release."""
    image, folder, raw, name, base = args.worker
    root, b = Path(folder), int(base)
    lib = native(c.CDLL(image))
    out, work = recover(lib, root, bytes.fromhex(raw), accept=True)
    h, records = oracle(root, name, args.captures)
    n = len(records)
    catalog = expected(h, n, 0)[0]
    require(out[:len(catalog)] == catalog and not any(out[len(catalog):]), "catalog mismatch")
    reads = projected(h.versions, n, True)[:2]
    extra = n - b, sum(map(len, records[b:]))
    require(work == reads + costs(h, n) + extra, "recovery counts")
    print(name, b, n, *work, flush=True)


def controls(lib, h, records, b, trusted):
    """Reject inconsistent evidence even when local checksums remain valid."""
    root, n = h.directory, len(records)
    log, tip = root / "db/log", root / "db/tip"
    selected, owner = root / "db/rxv.b", root / "owner/receipt"
    with locked(lib, root):
        recover(lib, root, trusted)
    recover(lib, root, trusted, capacity=216 + 177 * n)
    suffix = h.rows[b:]
    swapped = [suffix[1], suffix[0], *suffix[2:]]
    omitted = [*suffix[:-1], suffix[-2]]
    # C0 and the ordered commitment are externally selected, never learned locally.
    for wrong in (trusted[:-1], trusted + b"x", flip(trusted, 0), flip(trusted, 4), flip(trusted, -1),
                  receipt(h, b, 0), receipt(h, b - 1, 0), receipt(h, b, 1, swapped),
                  receipt(h, b, 1, omitted), receipt(h, b, 1, suffix[:-1]),
                  receipt(h, b, 1, [flip(suffix[0], 169), *suffix[1:]]),
                  receipt(h, b, 1, [], h.tips[b])):
        recover(lib, root, wrong)
    # Any nonzero raw mode is invalid before native typed access.
    for mode in (1, 2, 254, 255):
        recover(lib, root, trusted[:100] + bytes([mode]) + trusted[101:])
    # Count arithmetic must reject before any derived bound can wrap.
    for count in (0, 1025 - b, 2**64 - 1):
        recover(lib, root, trusted[:596] + le(count) + trusted[604:])
    # Both pre-base and later records are mandatory even on unrelated branches.
    for path, variants in (
        (log, (flip(h.log, 262), flip(h.log, -1), h.log[:-1], h.log + b"x")),
        (tip, (h.tips[b], h.tips[-1][:-1], h.tips[-1] + b"x")),
        (selected, (None, selected.read_bytes()[:-1], expected(h, b - 1, 0)[0], flip(selected.read_bytes(), -1))),
        (owner, (None, expected(h, b, 0)[1], expected(h, b - 1, 0)[1])),
    ):
        original = path.read_bytes()
        # Restore each disposable fixture only after the refusal inventory matches.
        for value in variants:
            # Exercise checked absence separately from malformed presence.
            if value is None:
                path.unlink()
            # Preserve the selected length where possible.
            else:
                path.write_bytes(value)
            recover(lib, root, trusted)
            path.write_bytes(original)
    base_catalog, ack = expected(h, b, 1)
    # A resealed owner and recomputed chain cannot authorize a different snapshot.
    body = flip(ack[:-32], 218)
    wrong = body + digest(body)
    owner.write_bytes(wrong)
    recover(lib, root, receipt(h, b, 1, base=wrong))
    # Force the framed row checks even with a matching independent commitment.
    for offset in (32, 64, 161, 169):
        catalog = flip(base_catalog, 217 + offset)
        selected.write_bytes(catalog)
        body = ack[:218] + digest(catalog)
        wrong = body + digest(body)
        owner.write_bytes(wrong)
        recover(lib, root, receipt(h, b, 1, base=wrong))
    owner.write_bytes(ack)
    selected.write_bytes(base_catalog)
    # Impossible extents must fail even when the local tip agrees with the receipt.
    for size in (0, 2**64 - 1):
        header = h.tips[-1][:109] + le(size) + h.tips[-1][117:-32]
        final = header + digest(header)
        tip.write_bytes(final)
        recover(lib, root, receipt(h, b, 1, final=final))
    end = int.from_bytes(h.tips[b][109:117], "little")
    log.write_bytes(h.log[:end])
    tip.write_bytes(h.tips[b])
    recover(lib, root, trusted)
    # Rebuild a locally sealed chain around malformed wire length or bad edit encoding.
    for index in (37, -1):
        damaged = bytearray(records[-1][:-32])
        damaged[index] = 255
        data = bytes(damaged) + digest(damaged)
        parents = [entry[97:129] for entry in h.entries]
        altered = History(root, h.versions, [*records[:-1], data], parents, PROFILE)
        log.write_bytes(altered.log)
        tip.write_bytes(altered.tips[-1])
        recover(lib, root, receipt(altered, b, 1))
    log.write_bytes(h.log)
    tip.write_bytes(h.tips[-1])


def exercise(lib, name, b, captures=None):
    """Provision the base and advance only the journal through the final tip."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        h, records = oracle(root, name, captures)
        slot = int(b > 1)
        trusted = receipt(h, b, slot)
        prepare(lib, h, records, b - slot, rotate=bool(slot))
        # Challenge an interior base with the retained older catalog still present.
        if name == "fork" and b == 3:
            controls(lib, h, records, b, trusted)
        cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root, trusted.hex(), name, str(b)]
        # The worker consumes signed fixture files only for the post-admission comparison.
        if captures:
            cmd.extend(["--captures", captures])
        with unchanged(root):
            subprocess.run(cmd, check=True)


def main():
    """Run offline with no externally supplied accepted history at admission."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--worker", nargs=5)
    parser.add_argument("--captures", type=Path)
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    args = parser.parse_args()
    # Workers have no inherited reader or fixture handles.
    if args.worker:
        worker(args)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = native(build(Path(tmp), "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        # Include genesis, both sides of the checkpoint, fork switch and empty suffix.
        for b in (1, 3, 10, 11, 12, 13):
            exercise(lib, "fork", b)
        exercise(lib, "capacity", 1)
        # Compare all accepted signed Tiny rows including the base.
        if args.tiny:
            exercise(lib, "tiny", 39, args.tiny)
        # Each Full family has an independently accepted identity.
        if args.full:
            exercise(lib, "fallback", 3, args.full)
            exercise(lib, "ticket", 3, args.full)
        print("verified RXU1", args.level, lib.rx_suffix_size())


# Only the explicit offline driver provisions stores.
if __name__ == "__main__":
    main()
