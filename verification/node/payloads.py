# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare inline and owned report bytes and signed rows on disposable stopped archives."""

import argparse
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import tempfile

from authoring import frame
from panel import ROOT, read_stopped, require
from reportbranch import digest, ed25519
from siblings import block

COST = 65739 + 96
CREDIT = 64 * COST


def assurance(parent, bits, index):
    """Sign one public Tiny availability assertion over the actual parent."""
    bitmap = bytes([bits])
    message = b"jam_available" + digest(parent + bitmap)
    return bitmap + struct.pack("<H", index) + ed25519(1, message, first=index)[1]


def exercise(binary, owned, base, root, archives, fault):
    """Use a fresh author for each independently signed branch and reservation."""
    config = (base / "3.rxn").read_bytes()
    archived = read_stopped(base / "3")
    blocks = [block(archived, i) for i in range(1, 4)]
    parent = blocks[1][0]
    guarantee, release = [wire[297:] for _, wire in blocks[1:]]
    report = guarantee[3:434]
    require(len(guarantee) == 575 and len(release) == 342, "unexpected report fixture")
    # Report, credential tail, lookup anchor and erasure root all borrow the payload.
    retained = guarantee[3:571] + report[204:236] + report[36:68]

    def run(folder, items=(), slot=0, mode=0, limit=65, body=release,
            reject=False, failed=False, count=0, spare=0, calls=0):
        """Check all signer calls, allocation charges and aliases before shutdown."""
        path = folder / "node.sqlite"
        data = struct.pack("<I", not path.exists()) + frame(config)
        data += struct.pack("<III", limit, slot, mode) + frame(guarantee) + frame(body)
        result = subprocess.run([binary, path], input=data + b"".join(map(frame, items)),
                                timeout=90, capture_output=True)
        detail = (folder.name, mode, slot, result.returncode, result.stderr[-64:])
        # An import or restore allocation failure must terminate without callbacks.
        if reject:
            require(result.returncode == 1 and not result.stdout, detail)
            return
        require(result.returncode == 0 and len(result.stdout) >= 56, detail)
        left, idle, size, before, received, ok, after = struct.unpack("<7Q", result.stdout[-56:])
        require(received == len(items) and ok == int(not failed), detail)
        require(after == before + int(calls == 3 or (calls == 2 and count == 1)), detail)
        prefix = result.stdout[:-56]
        # At most one successful new seal can follow the two empty-message VRFs.
        if calls:
            require(prefix[:16] == bytes(16), "VRFs")
            if calls == 3:
                require(int.from_bytes(prefix[16:24], "little") > 0, "seal")
        require(size == (431 if count else 0), (detail, size))
        require(prefix[calls * 8:] == (retained if count else b""), ("alias or callback", detail))
        # Fault modes intentionally withhold all remaining allocation credit.
        expected = 0 if mode in (1, 2) else CREDIT - COST * (count + spare)
        require((left, idle) == ((expected, spare) if owned else (0, 0)), (detail, left, idle))

    seed = root / "seed"
    seed.mkdir(parents=True)
    run(seed, [wire for _, wire in blocks[:2]])
    original = read_stopped(seed)
    signed = root / "signed"
    shutil.copytree(seed, signed)
    run(signed, slot=3, calls=3, count=1)
    complete = read_stopped(signed)
    key, = [k for k in complete if k.startswith(b"P") and len(k) == 37]
    value = complete[key]
    require(value[145:-32] == blocks[2][1], "signed release differs from fixture")
    run(signed, count=1, limit=4)
    require(read_stopped(signed) == complete, "cold report changed rows")
    # Change only the last availability signer on a separate private branch.
    fork = root / "fork"
    shutil.copytree(seed, fork)
    alternative = release[:-70] + assurance(parent, 2, 5) + release[-3:]
    run(fork, slot=3, body=alternative, calls=3, count=1)
    sibling = read_stopped(fork)[key][145:-32]
    require(sibling != value[145:-32], "identical sibling")
    both = root / "both"
    shutil.copytree(seed, both)
    run(both, [blocks[2][1], sibling], count=2)
    frozen = read_stopped(both)
    run(both, count=2, limit=5)
    require(read_stopped(both) == frozen, "sibling reopen changed rows")
    # A clear fifth vote leaves the single live core below the threshold.
    split = root / "split"
    shutil.copytree(seed, split)
    minority = release[:-70] + assurance(parent, 0, 4) + release[-3:]
    run(split, slot=3, body=minority, calls=3, spare=1)
    empty = read_stopped(split)
    run(split)
    require(read_stopped(split) == empty, "empty report changed rows")
    # Reconstruct each proposal status on precisely its original parent revision.
    for pending in (False, True):
        dest = root / ("pending" if pending else "completed")
        shutil.copytree(seed, dest)
        row = value[:145] + digest(value[:145]) if pending else value
        with closing(sqlite3.connect(dest / "node.sqlite")) as db:
            db.execute("INSERT INTO rx(k,v) VALUES (?,?)", (key, row))
            db.commit()
        snapshot = read_stopped(dest)
        # Intervening admission uses the spare. The retry must check room first.
        if owned:
            for capacity in (4, 5):
                stage = root / f"{dest.name}-{capacity}"
                shutil.copytree(dest, stage)
                run(stage, [sibling], 3, 2, capacity, failed=capacity == 5, count=1)
                require(read_stopped(stage)[key] == row, "proposal rewritten")
        run(dest, slot=3, calls=2, count=int(not pending), spare=int(pending))
        require(read_stopped(dest) == (snapshot if pending else complete), "retry")
    # No admission, replay or local proposal may escape a failed allocation.
    if owned:
        for _ in range(2):
            run(seed, [blocks[2][1]], mode=1, reject=True)
            run(signed, mode=1, reject=True)
            run(seed, slot=3, mode=1, failed=True)
            run(seed, slot=3, mode=3, body=release[:-1], failed=True)
        require(read_stopped(seed) == original and read_stopped(signed) == complete, "failure wrote rows")
    # Replay existing signed stores and their journals without touching the originals.
    profiles = {b"RXA1": 0, b"RXP1": 4, b"RXJ1": 5, b"RXD1": 6}
    for archive in archives:
        tag = (archive / "layout").read_bytes()[2436:2440]
        dest = root / archive.name
        require((archive / "3.rxn").read_bytes() == config, "different author")
        shutil.copytree(archive / "3", dest)
        snapshot = read_stopped(dest)
        run(dest, mode=profiles[tag], count=int(tag != b"RXP1"))
        # RXD1 rechecks custody at the probe clock and advances just its sealed mark.
        if tag == b"RXD1":
            clock = struct.pack("<Q", 480)
            snapshot[b"T"] = clock + digest(clock)
            require(read_stopped(dest) == snapshot, "unexpected custody change")
            run(dest, mode=profiles[tag], count=1)
        require(read_stopped(dest) == snapshot, "journal changed on reopen")
    # Optional test build returns null on allocation of a 65,739-byte payload.
    if owned and fault:
        binary = fault
        run(seed)
        run(seed, slot=3, failed=True)
        run(seed, [blocks[2][1]], reject=True)
        run(signed, reject=True)
        require(read_stopped(seed) == original and read_stopped(signed) == complete, "allocator wrote rows")
    return complete, frozen, empty


def main():
    """Compare every stored row across independently built probes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("inline", type=Path)
    parser.add_argument("owned", type=Path)
    parser.add_argument("--reopen", nargs="+", type=Path, default=[])
    parser.add_argument("--fault", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        root = Path(directory)
        baseline = exercise(args.inline.resolve(), False, args.archive, root / "inline", args.reopen, None)
        candidate = exercise(args.owned.resolve(), True, args.archive, root / "owned", args.reopen, args.fault)
        require(baseline == candidate, "inline and owned persistent rows differ")
        print("retained reports, retries, sibling admission and cold rows passed")


# Importing this helper must never invoke an owner.
if __name__ == "__main__":
    main()
