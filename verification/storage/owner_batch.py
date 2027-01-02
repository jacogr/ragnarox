#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise frozen native batches against independent accepted journal bytes."""

import argparse
import ctypes as c
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from incremental import BUILD, Version, digest, encode, require
from live_runs import fixture
from order_checks import costs
from owner_suffix import native, receipt, recover
from prefix import History, flip, le
from prefix_pair import directory, locked, prepare
from resume import build, projected
from stream_writer import history


def bind(lib):
    """Expose one native call, with no host-selected recovery position."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_batch_size.restype = size
    lib.rx_batch.argtypes = [ptr, c.c_int, ptr, size, size, c.c_int, ptr, ptr]
    lib.rx_batch.restype = c.c_bool
    return native(lib)


def invoke(lib, root, packet, cut=0, stop=0):
    """Pass the exact frozen intent and accept only a complete result."""
    expected = bytes(packet)[640:1276]
    scratch = c.create_string_buffer(lib.rx_batch_size())
    result = c.create_string_buffer(636)
    work = (c.c_uint64 * 10)()
    with directory(root) as parent:
        ok = lib.rx_batch(scratch, parent, packet, len(packet), cut, stop, result, work)
    # A failed batch has no externally usable intermediate receipt.
    if not ok:
        require(not any(bytes(result)) and not any(work), "partial result")
        return None
    require(bytes(result) == expected, "unexpected final receipt")
    return tuple(work)


def prefix(case, count):
    """Build the oracle from the accepted fixture without reading the store."""
    h = case.old
    parents = [entry[97:129] for entry in h.entries[:count]]
    return History(h.directory, h.versions[:count], case.records[:count], parents, h.identity[64:96])


def packet_for(case, b, start, end):
    """Frame the immutable outstanding batch and independent receipt pair."""
    h = prefix(case, end)
    slot = int(b > 1)
    prior = receipt(prefix(case, start), b, slot)
    final = receipt(h, b, slot)
    roots = {v.target[:32]: v.target[32:64] for v in h.versions}
    table = b"".join(h.entries[i] + roots[h.entries[i][97:129]] + h.tips[i + 1] for i in range(start, end))
    return b"RXQ1" + prior + final + le(end - start) + table + b"".join(case.records[start:end])


def provision(lib, case, b, count):
    """Publish only the selected base and an exact independently known prefix."""
    slot = int(b > 1)
    prepare(lib, prefix(case, count), case.records[:count], b - slot, rotate=bool(slot))


def reject(lib, root, packet):
    """Reject without changing an already stopped fixture."""
    with unchanged(root):
        require(invoke(lib, root, packet) is None, "unexpected batch acceptance")


def success(lib, root, case, b, start, end, visible, *, report=False):
    """Compare every published byte and the cost of the single admission."""
    packet = packet_for(case, b, start, end)
    h = prefix(case, end)
    with unchanged(root / "owner"):
        before = {p: (p.stat().st_ino, p.read_bytes()) for p in (root / "db").glob("rxv.*")}
        work = invoke(lib, root, packet)
        require(work is not None, "batch refused")
        after = {p: (p.stat().st_ino, p.read_bytes()) for p in (root / "db").glob("rxv.*")}
        require(before == after, "catalog rewrite")
    require((root / "db/log").read_bytes() == h.log and (root / "db/tip").read_bytes() == h.tips[-1],
            "publication mismatch")
    initial = projected(h.versions, visible, True)[:2] + costs(h, visible)
    require(work[:5] == initial and work[5:7] == (visible - b, sum(map(len, case.records[b:visible]))),
            "admission work")
    restored = 0
    # The first delta restores its actual parent. A continuing path stays live.
    for i in range(visible, end):
        path = h.versions[i].path
        # A checkpoint always starts from the empty sentinel.
        if len(path) > 1 and (i == visible or path[-2] != i - 1):
            restored += len(path) - 1
    require(work[7:9] == (restored, end - visible), "steady work")
    # Independent fresh full verification must reconstruct the accepted rows.
    if report:
        out, _ = recover(lib, root, packet[640:1276], accept=True)
        require(out[217:217 + 177 * end] == b"".join(h.rows), "reopen parity")
        print(b, start, end, visible, *work)
    with unchanged(root):
        repeated = invoke(lib, root, packet)
        require(repeated and repeated[7:] == (0, 0, 0), "duplicate retry")


def controls(lib, case):
    """Separate whole-packet refusal from late state-dependent stranding."""
    root = case.old.directory
    b, start, end = 3, 5, 13
    provision(lib, case, b, start)
    packet = packet_for(case, b, start, end)
    with locked(lib, root):
        reject(lib, root, packet)
    last = 1284 + 414 * (end - start - 1)
    # Alter late fields even though all earlier rows remain valid.
    for offset in (0, 4, 104, 608, 640, 740, 1275, last, last + 64, last + 97, last + 169, last + 201, -1):
        reject(lib, root, flip(packet, offset))
    # Bound count before table access and require exact exhaustion.
    for m in (0, 17, 2**64 - 1):
        reject(lib, root, packet[:1276] + le(m) + packet[1284:])
    # All pending names fail closed, including symlinks to absent files.
    for name in ("db/pending", "db/rxv.pending", "owner/rxv.pending"):
        path = root / name
        path.write_bytes(b"pending")
        reject(lib, root, packet)
        path.unlink()
        path.symlink_to("missing")
        reject(lib, root, packet)
        path.unlink()
    reject(lib, root, packet[:-1])
    reject(lib, root, packet + b"x")
    # The final edit count is invalid but all outer commitments and wire fields match.
    original = case.records[-1]
    raw = original[:-33] + bytes([255])
    case.records[-1] = raw + digest(raw)
    impossible = packet_for(case, b, start, end)
    require(invoke(lib, root, impossible) is None, "bad edits accepted")
    stranded = prefix(case, end - 1)
    require((root / "db/log").read_bytes() == stranded.log and
            (root / "db/tip").read_bytes() == stranded.tips[-1], "wrong stranded prefix")
    reject(lib, root, impossible)
    case.records[-1] = original


def cuts(lib, folder):
    """Crash and unwind at the first row, checkpoint and final sibling."""
    b, start, end = 3, 5, 13
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        seed = Path(tmp)
        case = history(seed)
        provision(lib, case, b, start)
        packet = packet_for(case, b, start, end)
        # Each completed prefix is a potential restart position.
        for j in range(end - start + 1):
            with tempfile.TemporaryDirectory(dir=folder) as target:
                root = Path(target)
                shutil.copytree(seed, root, dirs_exist_ok=True)
                observed = prefix(case, start + j)
                (root / "db/log").write_bytes(observed.log)
                (root / "db/tip").write_bytes(observed.tips[-1])
                success(lib, root, case, b, start, end, start + j)
                # Whole-batch retry must still check the final intent and prior root.
                for field in (64, 169):
                    reject(lib, root, flip(packet, 1284 + 414 * (end - start - 1) + field))
        # All first, middle and last publication boundaries use the same native path.
        for index in (5, 10, 12):
            # Positive controls terminate the process, negative controls return failure.
            for point in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10):
                # Post-close outcome loss is independent of the selected index.
                if point == 10 and index != 12:
                    continue
                # Both interruption modes must produce the same physical evidence.
                for sign in (-1, 1):
                    with tempfile.TemporaryDirectory(dir=folder) as target:
                        root = Path(target)
                        shutil.copytree(seed, root, dirs_exist_ok=True)
                        # A fresh worker loses every handle at the selected point.
                        if sign > 0:
                            cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root,
                                   packet.hex(), str(index - start), str(point)]
                            require(subprocess.run(cmd).returncode == 77, "missed exit")
                        # Ordinary failure must explicitly withhold the result.
                        else:
                            require(invoke(lib, root, packet, index - start, -point) is None, "failed reply")
                        published = index + int(point >= 6)
                        data = prefix(case, index + 1).log
                        # Only the header was appended at the earliest boundary.
                        if point == 1:
                            data = prefix(case, index).log + case.old.tips[index + 1]
                        require((root / "db/log").read_bytes() == data and
                                (root / "db/tip").read_bytes() == case.old.tips[published], "cut state")
                        pending = root / "db/pending"
                        require(pending.exists() == (point in (4, 5)), "pending state")
                        # An exact staged tail is still a refusal.
                        if point <= 5:
                            reject(lib, root, packet)
                        # Resume only a complete durable boundary.
                        else:
                            success(lib, root, case, b, start, end, published)


def limits(lib, folder):
    """Exercise exact count and aggregate byte boundaries on valid data."""
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        case = fixture(root)
        provision(lib, case, 1, 1008)
        reject(lib, root, packet_for(case, 1, 1008, 1025))
        success(lib, root, case, 1, 1008, 1024, 1008, report=True)
        reject(lib, root, packet_for(case, 1, 1024, 1025))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        case = history(root)
        provision(lib, case, 3, 10)
        # Large synthetic wires carry no edits and keep the empty checkpoint root.
        for extra in (1, 0):
            previous = case.old.versions[9]
            path = ()
            # The first value hits the single-record limit, the last tests the sum.
            for i, size in enumerate((4194255, 4194000, 353 + extra), 10):
                wire = previous.target[:64]
                wire += bytes(size - len(encode(wire, previous.target[32:64], len(path), [])))
                data = encode(wire, previous.target[32:64], len(path), [])
                wire = wire[:len(wire) - (len(data) - size)]
                data = encode(wire, previous.target[32:64], len(path), [])
                require(len(data) == size, "wire padding")
                target = digest(wire) + previous.target[32:64] + digest(wire) + bytes([len(path)])
                path += (i,)
                case.old.entries[i] = target + previous.target[:32] + digest(data) + le(size)
                previous = Version(target, path, size, 0, 0)
                case.old.versions[i] = previous
                case.records[i] = data
            # One excess byte must be refused before publishing the first value.
            if extra:
                reject(lib, root, packet_for(case, 3, 10, 13))
            # The exact 8 MiB packet payload and live path both fit.
            else:
                success(lib, root, case, 3, 10, 13, 10, report=True)


def main():
    """Exercise both synthetic and accepted signed transitions offline."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=5)
    args = parser.parse_args()
    # Workers have no fixture history or recovery selector.
    if args.worker:
        image, root, packet, cut, stop = args.worker
        invoke(bind(c.CDLL(image)), Path(root), bytes.fromhex(packet), int(cut), int(stop))
        raise RuntimeError("missed exit")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        lib = bind(build(folder, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        with tempfile.TemporaryDirectory(dir=folder) as target:
            controls(lib, history(Path(target)))
        limits(lib, folder)
        cuts(lib, folder)
        # Tiny spans checkpoints. Full exercises independently signed siblings.
        for name, captures in (("fork", None), ("tiny", args.tiny), ("fallback", args.full), ("ticket", args.full)):
            # Skip only optional unavailable capture sets.
            if name != "fork" and not captures:
                continue
            with tempfile.TemporaryDirectory(dir=folder) as target:
                root = Path(target)
                case = history(root, name, captures)
                b = 1 if name != "fork" else 3
                start = 5 if name == "fork" else 1
                provision(lib, case, b, start)
                # A new one-shot admission is explicit at every batch boundary.
                while start < case.n:
                    end = min(start + 16, case.n)
                    success(lib, root, case, b, start, end, start, report=True)
                    start = end
        print("verified RXQ1", args.level, lib.rx_batch_size())


# Only the explicit offline driver provisions stores.
if __name__ == "__main__":
    main()
