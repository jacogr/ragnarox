# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check public Tiny proposal capacity across cold opens on disposable SQLite stores."""

import argparse
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile

from epochgrid import PIN, digest, fixture
from panel import ROOT, read_stopped, require
from restart import decode, read_stopped as read_records, sealed
from siblings import block


def frame(data):
    """Prefix one complete signed input with its byte count."""
    return struct.pack("<I", len(data)) + data


def check_records(data, directory, count, attempted):
    """Match the native owner's retained views and allocation against the archive."""
    rows = read_records(directory)
    wires = bytearray()
    lengths = []
    chunks = used = 0
    spare = False
    # Reconstruct placement in acceptance order, including off-best children.
    for index in range(1, count):
        target = sealed(rows[b"I" + struct.pack("<Q", index)])[9:]
        link = sealed(rows[b"H" + target])
        raw = rows[b"B" + target]
        _, wire = decode(raw, link[64:], target, link[:32], False)
        wires.extend(struct.pack("<Q", len(wire)) + wire)
        require(0 < len(raw) <= 65536, "record length")
        lengths.append(len(raw))
        spare = True
        # A rollover consumes the spare without replenishing it.
        if not chunks or used + len(raw) > 65536:
            chunks += 1
            used = 0
            spare = False
        used += len(raw)
    spare |= attempted
    credit = (64 - chunks - int(spare)) * 65632
    # Native release events precede this final length-delimited probe output.
    expected = struct.pack("<4Q", credit, sum(lengths), used, spare) + wires
    require(data.endswith(expected), ("record placement or retained wire", count))
    # Report actual packing separately from the prepaid worst case.
    if count == 65:
        print("RXB1", min(lengths), max(lengths), sum(lengths), chunks, spare, file=sys.stderr)


def exercise(binary, root, pin, slot, prefix, limit, sibling=None, *, records=False):
    """Try the same proposal with exactly one free entry and with none."""
    def run(directory, capacity, at=0, items=(), refused=False, seal=False, append=False, short=False):
        """Reopen the owner and check callbacks separately from accepted entries."""
        path = directory / "node.sqlite"
        init = not path.exists()
        payload = struct.pack("<I", init) + frame(pin) + struct.pack("<II", capacity, at)
        result = subprocess.run([binary, path], input=payload + b"".join(map(frame, items)),
                                capture_output=True, timeout=90)
        # Allocation failure and short restore both precede signing.
        if capacity == 0 or short:
            require(result.returncode == 1 and not result.stdout, "expected startup refusal")
            return
        require(result.returncode == 0 and len(result.stdout) >= 32, result.stderr[-64:])
        before, received, ok, after = struct.unpack("<4Q", result.stdout[-32:])
        calls = [n for n, in struct.iter_unpack("<Q", result.stdout[:-32])]
        require(ok == 1 and after == before + int(append), ("author", before, after))
        require(received == (2**64 - 1 if refused else len(items)), "remote admission")
        # A pending request can acquire backing without publishing a child.
        if records:
            check_records(result.stderr, directory, after, bool(at and capacity > before and not append))
        # A previously completed or pending request still reconstructs its two VRFs.
        if at and capacity > before:
            require(calls[:2] == [0, 0] and len(calls) == 2 + int(seal), calls)
            require(not seal or calls[2] > 0, "missing header signature")
        # Every refusal and ordinary restore must avoid both VRF and seal calls.
        else:
            require(not calls, calls)

    seed = root / "seed"
    seed.mkdir()
    run(seed, limit, items=prefix)
    original = read_stopped(seed)
    require(len(prefix) + 2 == limit, "expected one free entry")
    run(seed, 0)
    run(seed, limit - 1, slot)
    require(read_stopped(seed) == original, "refusal changed the archive")
    signed = root / "signed"
    shutil.copytree(seed, signed)
    run(signed, limit, slot, seal=True, append=True)
    complete = read_stopped(signed)
    key, = [k for k in complete if k.startswith(b"P") and len(k) == 37]
    value = complete[key]
    require(int.from_bytes(key[-4:], "little") == slot, "wrong proposal slot")
    wire = value[145:-32]
    require(len(wire) > 297, "missing completed wire")
    run(signed, limit - 1, short=True)
    require(read_stopped(signed) == complete, "short restore changed rows")
    run(signed, limit)
    require(read_stopped(signed) == complete, "full reopen changed rows")
    run(seed, limit - 1, items=[wire], refused=True)
    require(read_stopped(seed) == original, "remote refusal changed rows")
    remote = root / "remote"
    shutil.copytree(seed, remote)
    run(remote, limit, items=[wire])
    require(read_stopped(remote) == {k: v for k, v in complete.items() if k != key}, "remote import")
    # An identical child with room must fail terminally without advancing the tail.
    if records and not prefix:
        duplicate = root / "duplicate"
        shutil.copytree(seed, duplicate)
        payload = struct.pack("<I", 0) + frame(pin) + struct.pack("<II", 3, 0) + frame(wire) * 2
        retry = subprocess.run([binary, duplicate / "node.sqlite"], input=payload,
                               capture_output=True, timeout=90)
        require(retry.returncode == 0 and not retry.stdout, "duplicate refusal")
        require(read_records(duplicate) == read_records(remote), "duplicate changed archive")
        check_records(retry.stderr, duplicate, 2, True)
    # Damage a disposable accepted record and require a closed, read-only failure.
    if records:
        damaged = root / "damaged"
        shutil.copytree(signed, damaged)
        target = sealed(complete[b"I" + struct.pack("<Q", limit - 1)])[9:]
        block_key = b"B" + target
        raw = complete[block_key]
        with closing(sqlite3.connect(damaged / "node.sqlite")) as db:
            db.execute("update rx set v=? where k=?", (raw[:-1] + bytes([raw[-1] ^ 1]), block_key))
            db.commit()
        snapshot = read_records(damaged)
        require(snapshot != complete, "missing corruption")
        run(damaged, limit, slot, short=True)
        require(read_records(damaged) == snapshot, "failed recovery changed rows")
    # An additional older sibling can consume the last record before the author wakes.
    if sibling is not None:
        full = root / "full"
        shutil.copytree(seed, full)
        run(full, limit, items=[sibling])
        frozen = read_stopped(full)
        run(full, limit, slot)
        require(read_stopped(full) == frozen, "fork-filled history changed")
        run(full, limit, items=[wire], refused=True)
        require(read_stopped(full) == frozen, "remote import at full capacity")
    # Replay the exact authorization at the original parent revision on fresh copies.
    for status in ("complete", "pending"):
        dest = root / status
        shutil.copytree(seed, dest)
        # Copy the pre-import state with just the relevant durable reservation.
        with closing(sqlite3.connect(dest / "node.sqlite")) as db:
            binding = value[:145]
            row = value if status == "complete" else binding + digest(binding)
            db.execute("insert into rx(k,v) values (?,?)", (key, row))
            db.commit()
        snapshot = read_stopped(dest)
        run(dest, limit - 1, slot)
        require(read_stopped(dest) == snapshot, "full history touched an existing proposal")
        run(dest, limit, slot, append=status == "complete")
        require(read_stopped(dest) == (complete if status == "complete" else snapshot), status)


def main():
    """Use a fresh genesis or a fork-filled prefix from two stopped slot-61 panels."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--forks", nargs=2, type=Path, metavar=("DENSE", "FORK"))
    parser.add_argument("--records", action="store_true", help="check the node_record_probe stream")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        root = Path(directory)
        # The independent fixture uses the same fixed public Tiny genesis as the panel.
        srs = root / "stf/safrole/zcash-srs-2-11-uncompressed.bin"
        srs.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin", srs)
        header, _, _, record = fixture(root)
        require(digest(header) == PIN, "anchor")
        exercise(args.binary.resolve(), root, b"RXN1" + bytes([0]) + record, 11, [], 2, records=args.records)
        print("short history author and recovery passed", flush=True)
        # These archived branches share slot 42 and diverge at 43.
        if args.forks:
            a, b = (read_stopped(p / "1.closed") for p in args.forks)
            dense = [block(a, j)[1] for j in range(11, 61)]
            forks = [block(b, j)[1] for j in range(43, 57)]
            folder = root / "forks"
            folder.mkdir()
            exercise(args.binary.resolve(), folder, b"RXN1" + bytes([2]) + record,
                     61, dense + forks[:-1], 65, forks[-1], records=args.records)
            print("fork-filled last entry and recovery passed", flush=True)


# Imports must never touch a signer or database.
if __name__ == "__main__":
    main()
