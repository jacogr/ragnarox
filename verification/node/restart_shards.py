# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure local recovery, evaluation, signing and peer service after a stopped Tiny run."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import shutil
import tempfile
import time

from availability import digest, refuse
from listeners import layout
from panel import ROOT, compare, inspect, owner, read_stopped, ready, require, until


def overlay(root, base):
    """Refresh only transport addresses while preserving the original bound suffix."""
    _, addresses = layout()
    original = (base / "layout").read_bytes()
    require(len(addresses) == 2428 and original[2436:2440] == b"RXD1", "wrong shard panel")
    (root / "layout").write_bytes(addresses + original[len(addresses):])


def restart(base, image, level, source, peers):
    """Use disposable copies of one closed shard panel with its bound clock."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        root = Path(directory)
        overlay(root, base)
        binary = root / "ragnarox"
        shutil.copy(image, binary)
        before = read_stopped(base / source)
        with ExitStack() as stack:
            children = []
            # Start only non-guarantor assurers and the late validator.
            for index in (*peers, 5):
                target = root / str(index)
                shutil.copytree(base / (source if index == 5 else str(index)), target)
                child = stack.enter_context(owner([binary, "run", target, base / f"{index}.rxn",
                                                   "--loopback", root / "layout", "--mcp"]))
                ready(child)
                children.append(child)
            until(time.time() + 4, children)
        after = read_stopped(root / "5")
        old, new = inspect(before, level, True), inspect(after, level, True)
        compare(old, new)
        require(old["history"] == new["history"], "changed signed history")
        probe = (root / "5.err").read_bytes()
        require(set(probe) <= set(b"QEAJ"), "unknown diagnostic on owner five")
        counts = {chr(tag): probe.count(tag) for tag in b"QEAJ"}
        served = [(root / f"{index}.err").read_bytes().count(b"S") for index in peers]
        print(source, peers, counts, "served", served, "rows", len(before), len(after), flush=True)
        require(counts["A"] == 0, "repeated announcement signing")
        # A completed local judgment must never lead to a second callback.
        if source == "5":
            require(old["history"][old["finalized"]]["slot"] == 3, "missing finality")
            require(before == after, "completed owner changed a persistent record")
            require(counts["J"] == 0, "repeated judgment signing")
            return counts
        require(counts["Q"] >= len(peers) and all(served), "missing live shard exchange")
        require(all(after[k] == v for k, v in before.items() if k.startswith((b"NAS1", b"NAE1"))),
                "changed evidence prefix")
        rights = [v for k, v in after.items() if k.startswith(b"NAS1") and k[36] == 145]
        # Two distinct holders cannot meet the recovery threshold.
        if len(peers) == 2:
            require(not rights and counts["E"] == counts["J"] == 0, "premature local release")
        # A third authenticated holder enables one evaluation and one local signature.
        else:
            require(counts["E"] == counts["J"] == 1, "wrong local work count")
            require(len(rights) == 1 and len(rights[0]) == 240, "missing completed local vote")
            require(any(v[90] == 145 and v[58:90] == rights[0][8:40] and v[95:-32] == rights[0][105:-32]
                        for k, v in after.items() if k.startswith(b"NAE1")), "missing exact local event")
        return counts


def damage(base, image):
    """A missing or inconsistent completion must still stop authenticated replay."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        root = Path(directory)
        shutil.copy(image, root / "ragnarox")
        # Refusal tests operate only on temporary database copies.
        overlay(root, base)
        shutil.copyfile(base / "5.rxn", root / "5.rxn")
        shutil.copytree(base / "5", root / "5")
        rows = read_stopped(root / "5")
        # Recheck the pending, mismatched and missing rights on both local operations.
        for key, value in rows.items():
            # Exclude non-signing history.
            if not key.startswith(b"NAS1"):
                continue
            prefix = value[:105]
            wrong = value[:73] + bytes([value[73] ^ 1]) + value[74:-32]
            refuse(root, 5, key, None)
            refuse(root, 5, key, prefix + digest(prefix))
            refuse(root, 5, key, wrong + digest(wrong))
            event, = [k for k, v in rows.items() if k.startswith(b"NAE1") and v[95:-32] == value[105:-32]]
            refuse(root, 5, event, None)


def interrupted(base, image, paused, level):
    """Peer finality alone must never suppress a still unresolved local duty."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        root = Path(directory)
        overlay(root, base)
        shutil.copy(image, root / "ragnarox")
        shutil.copy(paused, root / "paused")

        def command(index, name="ragnarox"):
            """Use the original owner identity with one independent database copy."""
            return [root / name, "run", root / str(index), base / f"{index}.rxn",
                    "--loopback", root / "layout", "--mcp"]

        with ExitStack() as stack:
            peers = []
            # All five original voters can attest to the finalized release.
            for index in range(5):
                shutil.copytree(base / str(index), root / str(index))
                child = stack.enter_context(owner(command(index)))
                ready(child)
                peers.append(child)
            shutil.copytree(base / "stopped", root / "5")
            with owner(command(5, "paused")) as initial:
                ready(initial)
                until(time.time() + 8, peers + [initial])
            before = read_stopped(root / "5")
            node = inspect(before, level, True)
            require(node["history"][node["finalized"]]["slot"] == 3, "peer finality missing")
            rights = [(k[36], len(v)) for k, v in before.items() if k.startswith(b"NAS1")]
            require(rights == [(240, 137)], "expected only a pending announcement")
            (root / "5.err").rename(root / "5.initial")
            with owner(command(5)) as resumed:
                ready(resumed)
                until(time.time() + 4, peers + [resumed])
        after = read_stopped(root / "5")
        compare(node, inspect(after, level, True))
        require(before == after, "pending owner changed a persistent record")
        # These are distinct launches and may enqueue different numbers of requests.
        for log in ("5.initial", "5.err"):
            data = (root / log).read_bytes()
            require(set(data) == set(b"QE") and data.count(b"Q") >= 3 and data.count(b"E") == 1,
                    "unresolved duty skipped or signed")
            print(log, "pending at finality", data.count(b"Q"), "requests, one evaluation, no signature")


def main():
    """Compare the completed archive with the same owner's earlier interrupted view."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("panel", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--paused", type=Path)
    args = parser.parse_args()
    base = args.panel.resolve()
    complete = restart(base, args.binary, args.level, "5", (1, 2, 4))
    # The unmodified policy is measured with identical diagnostic flags.
    if args.baseline:
        require(complete["Q"] >= 3 and complete["E"] == 1, "baseline did not recover")
    # Only the fully verified completed release avoids another evaluation.
    else:
        require(complete["Q"] == complete["E"] == 0, "duplicate local recovery")
    restart(base, args.binary, args.level, "partial", (1, 2))
    restart(base, args.binary, args.level, "partial", (1, 2, 4))
    damage(base, args.binary)
    # The second image stops after reservation and before the announcement callback.
    if args.paused:
        interrupted(base, args.binary, args.paused, args.level)
    print("verified completed restart, two partial restarts and eight replay refusals")


# Keep linked process checks separate from the fast suite.
if __name__ == "__main__":
    main()
