# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify native custody and direct assurance collection before the Tiny audit."""

import argparse
from contextlib import closing, ExitStack
from hashlib import blake2b
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

from online import schedule, verify
from panel import ROOT, inspect, owner, prepare, read_stopped, ready, require, until
from pending import ed25519, sources
from validate import exercise


def digest(body):
    """Match the local catalog checksum on disposable mutation cases."""
    return blake2b(body, digest_size=32).digest()


def direct(base, index, identities):
    """Count only direct evidence and verify its summary against the parent roster."""
    rows = read_stopped(base / str(index))
    direct_rows = {k: v for k, v in rows.items() if k.startswith(b"NCI1")}
    summary = {k: v for k, v in rows.items() if k.startswith(b"NCM1")}
    rights = {k: v for k, v in rows.items() if k.startswith(b"NCS1")}
    # An absent node imports the signed batch without collecting any direct statements.
    if index == 5:
        require(not direct_rows and not summary and not rights, "invented receipt")
        return
    require(len(direct_rows) == 4 and len(summary) == len(rights) == 1, "wrong receipt set")
    key, = rights
    parent = key[37:]
    require(key[4:36] == identities[index] and key[36] == 141, "wrong local identity")
    require(len(rights[key]) == 234 and rights[key][105:138] == parent + b"\x02", "local assurance")
    revisions = set()
    # Each remote validator supplied one independently authenticated assurance.
    for position in range(5):
        # The local signed response is retained separately.
        if position == index:
            continue
        key = b"NCI1" + parent + position.to_bytes(2, "little")
        value = direct_rows[key]
        require(len(value) == 211 and value[:42] == b"RXI1" + key, "wrong peer row")
        require(value[50:82] == identities[position] and value[82:115] == parent + b"\x02", "bad binding")
        require(digest(value[:-32]) == value[-32:], "invalid row checksum")
        revisions.add(int.from_bytes(value[42:50], "little"))
    require(len(revisions) == 4 and max(revisions) <= int.from_bytes(rows[b"M"][60:68], "little"),
            "invalid receipt revisions")
    key = b"NCM1" + parent
    payload = b"RXM1" + key + bytes([31 ^ (1 << index)]) + max(revisions).to_bytes(8, "little")
    require(summary[key] == payload + digest(payload), "unbound receipt summary")


def refuse(base, index, key, value):
    """Run a single mutation against an isolated copy with the original identity."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        target = Path(directory) / str(index)
        shutil.copytree(base / str(index), target)
        with closing(sqlite3.connect(target / "node.sqlite")) as db:
            # Exercise loss of both signing and observation records.
            if value is None:
                db.execute("DELETE FROM rx WHERE k=?", (key,))
            # Keep the original key on semantic mutations.
            else:
                db.execute("UPDATE rx SET v=? WHERE k=?", (value, key))
            require(db.total_changes == 1, "mutation did not change one row")
            db.commit()
        process = subprocess.run([base / "ragnarox", "run", target, base / f"{index}.rxn",
                                  "--loopback", base / "layout", "--mcp"], cwd=directory,
                                 env={"PATH": ""}, capture_output=True, timeout=10)
        require(process.returncode == 1 and not process.stdout, ("damaged archive reached ready", index, key))


def damage(base):
    """Require failure before readiness even where a changed record is resealed."""
    rows = read_stopped(base / "0")
    summary, = [k for k in rows if k.startswith(b"NCM1")]
    a, b, _, _ = sorted(k for k in rows if k.startswith(b"NCI1"))

    def change(key, offset, replacement):
        """Recompute the digest so each semantic check is exercised independently."""
        data = bytearray(rows[key][:-32])
        data[offset:offset+len(replacement)] = replacement
        return key, bytes(data) + digest(data)

    cases = [(summary, None), (a, None), change(summary, 40, b"\xff"), change(summary, 40, b"\x1f"),
             change(summary, 41, bytes(8)), change(a, 42, rows[b][42:50]), change(a, 42, b"\xff" * 8),
             change(a, 50, rows[b][50:82]), change(a, 82, rows[b][82:179]),
             change(a, 178, bytes([rows[a][178] ^ 1]))]
    # The original stopped set always stays immutable.
    for key, value in cases:
        refuse(base, 0, key, value)
    # Cover all local signatures in the release, including the four non-authors.
    for index in range(5):
        archive = read_stopped(base / str(index))
        right, = [k for k in archive if k.startswith(b"NCS1")]
        refuse(base, index, right, None)
        pending = archive[right][:105]
        refuse(base, index, right, pending + digest(pending))
        other = read_stopped(base / str((index + 1) % 5))
        response, = [value[105:-32] for k, value in other.items() if k.startswith(b"NCS1")]
        wrong = pending + response
        refuse(base, index, right, wrong + digest(wrong))


def reopen(base, index):
    """Recheck the signed inbox, local obligation and release on a separate copy."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        image = Path(directory) / "ragnarox"
        shutil.copy(base / "ragnarox", image)
        target = Path(directory) / str(index)
        shutil.copytree(base / str(index), target)
        before = read_stopped(target)
        with owner([image, "run", target, base / f"{index}.rxn", "--loopback", base / "layout", "--mcp"]) as child:
            ready(child)
        after = read_stopped(target)
        require(before.keys() == after.keys(), "restart changed inventory")
        require(all(after[k] == v for k, v in before.items() if k != b"T"), "restart rewrote history")
        require(int.from_bytes(after[b"T"][:8], "little") >= int.from_bytes(before[b"T"][:8], "little"),
                "clock regression")


def interrupted(args, wires, bundle):
    """Stop one callback before signing and prove a normal restart leaves it pending."""
    base = args.runtime
    commands, epoch = prepare(args.binary, args.configs, base)
    (base / "epoch").write_text(str(epoch))
    body = wires[1][297:]
    with (base / "layout").open("ab") as layout:
        layout.write(b"RXD1" + len(body).to_bytes(2, "little") + body + bytes(2))
    (base / "bundle").write_bytes(bundle)
    guarantors, _ = sources(wires[1])
    # Only the two credential owners can distribute the work.
    for index in guarantors:
        commands[index][-1:-1] = ["--bundle", base / "bundle"]
    paused = commands[1].copy()
    paused[0] = base / "paused"
    shutil.copy(args.paused, paused[0])
    with ExitStack() as stack:
        peers = [stack.enter_context(owner(commands[i])) for i in (0, 2, 3, 4)]
        with owner(paused) as first:
            # Leave owner five absent throughout the interruption.
            for child in peers + [first]:
                ready(child)
            until(epoch + 22, peers + [first])
        shutil.copytree(base / "1", base / "stopped")
        with owner(commands[1]) as resumed:
            ready(resumed)
            until(epoch + 27, peers + [resumed])
    before = read_stopped(base / "stopped")
    after = read_stopped(base / "1")
    key, = [k for k in before if k.startswith(b"NCS1")]
    require(len(before[key]) == 137 and before[key] == after[key], "assurance callback repeated")
    # Four direct assurances cannot supply the absent fifth signature.
    for index in range(5):
        rows = read_stopped(base / str(index))
        node = inspect(rows, args.level, True)
        require(len(node["history"]) == 3 and node["history"][node["best"]]["slot"] == 2,
                "unexpected release while pending")
        require(not any(k.startswith(b"NA") for k in rows), "unexpected audit")
    print("verified pending assurance before release and after normal restart")


def main():
    """Run a late return after the active five formed the release without supplied assurances."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--paused", type=Path)
    args = parser.parse_args()
    args.runtime = args.runtime.resolve()
    args.case = "absent"
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        wires, roots, bundle = exercise(Path(directory), "-O" + args.level)
    # The pending control stops before any valid release can be formed.
    if args.paused:
        interrupted(args, wires, bundle)
        return
    schedule(args, wires, bundle, custody=True)
    verify(args, wires, roots, custody=True)
    keys = ed25519(6, b"")[0]
    identities = [keys[i:i+32] for i in range(0, 192, 32)]
    # Only the five active owners witnessed the direct traffic.
    for index in range(6):
        direct(args.runtime, index, identities)
        reopen(args.runtime, index)
    damage(args.runtime)
    print("verified five local assurances, twenty direct receipts, six reopens and twenty-five damaged archives")


# Keep independent process scheduling outside routine CI.
if __name__ == "__main__":
    main()
