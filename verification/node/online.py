# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise six independent Tiny owners with an audited report and one restart."""

import argparse
from contextlib import ExitStack, closing
import json
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import tempfile

from panel import ROOT, agreement, compare, inspect, owner, prepare, read_stopped, ready, require, until
from pending import encode, sources
from validate import exercise

TRACE = struct.Struct("<QQQ32s32s32s32s")


def schedule(args, wires, bundle, custody=False):
    """Supply signed extrinsics, then control process lifetimes only."""
    base = args.runtime
    commands, epoch = prepare(args.binary, args.configs, base)
    (base / "epoch").write_text(str(epoch))
    with (base / "layout").open("ab") as layout:
        # The custody case supplies only a signed guarantee and an empty assurance field.
        if custody:
            body = wires[1][297:]
            layout.write(b"RXD1" + len(body).to_bytes(2, "little") + body + bytes(2))
        # The direct audit cases start from a pre-signed release.
        else:
            layout.write(b"RXJ1" + encode(wires)[4:])
    # The missing-work control supplies neither guarantor.
    if args.case != "missing":
        # The altered file has the original size and a different digest.
        if args.case == "mismatch":
            bundle = bundle[:-1] + bytes([bundle[-1] ^ 1])
        (base / "bundle").write_bytes(bundle)
        pair, _ = sources(wires[1])
        # Only historical credential owners receive the optional input.
        for index in pair:
            commands[index][-1:-1] = ["--bundle", base / "bundle"]
    first = commands[5].copy()
    # Pause the signing callback on the first run of this owner alone.
    if args.case == "pending":
        first[0] = base / "paused"
        shutil.copy(args.paused, first[0])
    with ExitStack() as stack:
        peers = [stack.enter_context(owner(command)) for command in commands[:5]]
        with owner(first) as last:
            # Require all listeners before the first block.
            for child in peers + [last]:
                ready(child)
            stop = 16 if args.case == "absent" else 32
            until(epoch + (10 if custody else stop), peers + [last])
        shutil.copytree(base / "5", base / "stopped")
        until(epoch + 40, peers)
        with owner(commands[5]) as last:
            ready(last)
            until(epoch + 68, peers + [last])


def trace(path, target, root, parent, body_count, cleared, anchor):
    """Check observable head transitions separately from the durable decision log."""
    rows = list(TRACE.iter_unpack(path.read_bytes()))
    require(rows and rows[0][2:5] == (0, parent, anchor), "missing initial retention")
    require(rows[-1][2] == body_count, "wrong final evidence count")
    prior = (0, 0, 0)
    selected = finalized = None
    # A restart can repeat the last revision but cannot regress either head here.
    for now, revision, count, best, final, block, state in rows:
        require(now >= prior[0] and revision >= prior[1] and count >= prior[2], "trace regressed")
        prior = (now, revision, count)
        require((block, state) == (target, root), "wrong release")
        require(best in (target, parent) and final in (anchor, parent, best), "unexpected head")
        # Save the first revision at which each head moves.
        if best == target and selected is None:
            selected = revision
        # The selected-only interval must be independently observable.
        if final == target and finalized is None:
            finalized = revision
        require((best == target) == (selected is not None), "selection regressed")
        require((final == target) == (finalized is not None), "finality regressed")
    # Only a successful work scenario can clear the release.
    if cleared:
        require(selected and finalized and selected < finalized, "missing head transition")
    # Missing and altered inputs have no synthetic negative judgment.
    else:
        require(selected is None and finalized is None, "pending release selected")
    return dict(imported=rows[0][0], selected=selected, finalized=finalized, last=rows[-1][0])


def reject_damage(base):
    """Delete individual journal records only from disposable closed copies."""
    rows = read_stopped(base / "5")
    events = sorted(k for k in rows if k.startswith(b"NAE1"))
    cases = [[key] for key in rows if key.startswith((b"NAC1", b"NAS1"))]
    cases.extend([events[i]] for i in (0, 5, -1))
    cases.append([key for key in rows if key.startswith((b"NAC1", b"NAE1"))])
    require(len(cases) == 7, "unexpected audit scope count")
    # Exercise missing signing records, holes, orphan events and total log loss.
    for keys in cases:
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            target = Path(directory) / "5"
            shutil.copytree(base / "5", target)
            with closing(sqlite3.connect(target / "node.sqlite")) as db:
                db.executemany("DELETE FROM rx WHERE k=?", [(key,) for key in keys])
                db.commit()
            process = subprocess.run([base / "ragnarox", "run", target, base / "5.rxn",
                                      "--loopback", base / "layout"], cwd=directory,
                                     env={"PATH": ""}, capture_output=True, timeout=10)
            require(process.returncode == 1 and not process.stdout, "damaged journal reached ready")


def verify(args, wires, roots, custody=False):
    """Compare stopped signed histories with the independent reference."""
    base = args.runtime
    cleared = args.case in ("absent", "pending")
    participants = 5 if args.case == "pending" else 6
    expected = participants * (2 if cleared else 1)
    old = read_stopped(base / "stopped")
    before = inspect(old, args.level, True)
    nodes, observations = [], []
    common = None
    # Never open live archives.
    for index in range(6):
        rows = read_stopped(base / str(index))
        node = inspect(rows, args.level, True)
        nodes.append(node)
        require(len(node["history"]) == 4, "incomplete history")
        require(node["best"] == node["finalized"], "unexpected best")
        require(node["history"] == nodes[0]["history"], "history mismatch")
        hashes = {}
        # Check the accepted wire and its exact posterior commitment.
        for key, block in node["history"].items():
            slot = block["slot"]
            hashes[slot] = bytes.fromhex(key)
            # Genesis has no signed wire.
            if slot:
                require(wires[slot - 1] in rows[b"B" + hashes[slot]], "wrong wire")
                require(block["root"] == roots[slot - 1].hex(), "wrong posterior")
        events = [value for key, value in rows.items() if key.startswith(b"NAE1")]
        bodies = {(value[90], value[95:-32]) for value in events}
        require(len(events) == len(bodies) == expected, "missing or duplicated evidence")
        require(sum(kind == 240 for kind, _ in bodies) == participants, "wrong duty count")
        require(sum(kind == 145 for kind, _ in bodies) == expected - participants, "wrong vote count")
        # Order and forwarding peer need not be identical.
        if common is None:
            common = bodies
        require(common == bodies, "different signed evidence")
        anchor = hashes[1] if custody and index == 5 else hashes[2]
        observations.append(trace(base / f"{index}.err", hashes[3], roots[2], hashes[2], expected, cleared, anchor))
    compare(before, nodes[5])
    # Show that the five peers finalized before owner five even imported the release.
    if args.case == "absent":
        require(len(before["history"]) == (2 if custody else 3) and not any(k.startswith(b"NA") for k in old), "late stop")
        reject_damage(base)
        # All first five owners must have finalized before the returning import.
        for index in range(5):
            samples = TRACE.iter_unpack((base / f"{index}.err").read_bytes())
            when = next(row[0] for row in samples if row[4] == row[5])
            require(when < observations[5]["imported"], "late quorum")
    # A pending signing right cannot grant another callback on restart.
    if args.case == "pending":
        reservations = [(k[36], len(v)) for k, v in old.items() if k.startswith(b"NAS1")]
        require(reservations == [(240, 137)], "missing pending duty")
        require(old == read_stopped(base / "5"), "pending archive changed")
    result = agreement(nodes)
    require(result["slot"] == (3 if cleared else 2), "unexpected checkpoint")
    result["observations"] = observations
    (base / "report.json").write_text(json.dumps(result, indent=2) + "\n")
    print(args.case, result["slot"], result["finalized"], expected, "statements per owner")


def main():
    """Generate the signed reference before starting the public clocks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--case", required=True, choices=("absent", "pending", "missing", "mismatch"))
    parser.add_argument("--paused", type=Path)
    args = parser.parse_args()
    args.runtime = args.runtime.resolve()
    # A pending test requires both images.
    if (args.case == "pending") != bool(args.paused):
        parser.error("use --paused only and always for the pending case")
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        wires, roots, bundle = exercise(Path(directory), "-O" + args.level)
    schedule(args, wires, bundle)
    verify(args, wires, roots)


# The process panel is opt-in and separate from CI.
if __name__ == "__main__":
    main()
