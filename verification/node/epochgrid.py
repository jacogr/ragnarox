# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Observe the signed Tiny epoch boundary on six standalone loopback owners."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import shutil
import struct
import tempfile
import time

from panel import ROOT, agreement, compare, inspect, owner, prepare, read_stopped, ready, require, until
from epoch import fixture, digest

PIN = bytes.fromhex("161748ef07cec83b05dd71d3c6a3c599ccb5b9966e7f05daf58f0955def32f7b")


def prepare_grid(binary, base, epoch_offset):
    """Generate the private fixture before starting the process clock."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        path = Path(directory)
        srs = path / "stf/safrole/zcash-srs-2-11-uncompressed.bin"
        srs.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin", srs)
        header, _, _, record = fixture(path)
        require(digest(header) == PIN, "unexpected test anchor")
        # Six positions share one committed anchor.
        for i in range(6):
            (path / f"{i}.rxn").write_bytes(b"RXN1" + bytes([i]) + record)
        return prepare(binary, path, base, epoch_offset=epoch_offset)


def launch(binary, base, paused):
    """Observe the original grid through finality and a full restart."""
    commands, epoch = prepare_grid(binary, base, -66)
    # Stop all six after durable import and before boundary ballots.
    if paused:
        image = base / "paused"
        shutil.copy(paused, image)
        with ExitStack() as stack:
            owners = [stack.enter_context(owner([image, *cmd[1:]])) for cmd in commands]
            # Each independent writer must be ready before the boundary.
            for child in owners:
                ready(child)
            require(time.time() < epoch + 72, "late startup")
            until(epoch + 82, owners)
        # Keep the pre-vote checkpoint immutable through both subsequent launches.
        for i in range(6):
            (base / f"{i}.err").rename(base / f"{i}.early")
            shutil.copytree(base / str(i), base / f"{i}.selected")
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for command in commands]
        # All six sockets must be ready before starting the slot schedule.
        for child in owners:
            ready(child)
        until(epoch + (102 if paused else 92), owners)
    # Keep traces and closed archives distinct across process sessions.
    for i in range(6):
        (base / f"{i}.err").rename(base / f"{i}.first")
        shutil.copytree(base / str(i), base / f"{i}.closed")
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for command in commands]
        # The second session observes only the restored policy.
        for child in owners:
            ready(child)
        until(time.time() + 8, owners)


def greetings(path, index, resumed, node, rows, expected_calls, early=False):
    """Match every decoded greeting to the correct epoch and finality journal."""
    prior = {j for j in range(6) if j != index and (j // 2 == index // 2 or j % 2 == index % 2)}
    positions = [1, 0, 2, 3, 4, 5]
    new = {j for j in range(6) if j != index and
           (positions[j] // 2 == positions[index] // 2 or positions[j] % 2 == positions[index] % 2)}
    required = prior | new
    old, active = set(), set()
    changed = False
    calls = []
    # A revision records the first publication of the new manager policies.
    for event, value in struct.iter_unpack("<QQ", path.read_bytes()):
        # Epoch events carry the current slot and the durable revision.
        if event >= 13:
            require(not changed and event < 24 and value <= node["revision"], "wrong epoch event")
            final = bytes.fromhex(node["finalized"])
            require(any(k.startswith(b"RXGJ") and int.from_bytes(k[4:], "little") <= value
                        and row[132:164] == final for k, row in rows.items()), "grid before finality")
            changed = True
        # Observe acquired callbacks independently of the signed journal.
        elif event in (3, 4):
            calls.append((event - 2, value))
        # The old policy must never include a newly added edge.
        elif event == 0:
            require(not resumed and not changed and value in prior, "premature greeting")
            old.add(value)
        # Only the activated grid may account for new peers.
        else:
            require(changed and event == 1 and value in required, "unexpected greeting")
            active.add(value)
    require(calls == expected_calls, ("unexpected signing calls", index, calls))
    # A stopped selected head cannot activate the grid before finality.
    if early:
        require(not changed and old == prior and not active, "premature transition")
        return len(old), 0
    require(changed, "no transition")
    require(old == (set() if resumed else prior), "initial greeting coverage")
    require(old | active == required, ("updated greeting coverage", index, old, active, required))
    return len(old), len(active)


def ballots(rows, node, slots):
    """Match every local reservation to the precise authenticated header and root."""
    matched = []
    # All G records were authenticated by the storage audit before this check.
    for key, raw in sorted(rows.items()):
        # Only the local vote namespace records signing outcomes.
        if len(key) != 50 or key[:1] != b"G":
            continue
        require(len(raw) == 246, "pending local vote")
        prefix = b"RXGV1" + PIN + key[33:] + node["position"].to_bytes(2, "little")
        targets = []
        # Identify the unique signed target without assuming a specific round.
        for h, block in node["history"].items():
            link = rows[b"H" + bytes.fromhex(h)]
            message = prefix + link[64:-32] + link[:32]
            # Each journaled binding must refer to an admitted target.
            if digest(message) == raw[118:150]:
                targets.append((block["slot"], key[-1]))
        require(len(targets) == 1, "unknown local vote")
        matched.extend(targets)
    require(sorted(matched) == [(s, phase) for s in slots for phase in (1, 2)], "stale or duplicate ballot")


def verify(base, level, paused):
    """Compare every stopped archive, including each owner's prior session."""
    nodes = []
    # The pinned genesis must be explicit, independent of stored bytes.
    for index in range(6):
        prior = read_stopped(base / f"{index}.closed")
        rows = read_stopped(base / str(index))
        # Confirm that the ordinary verifier rejects the alternate genesis.
        try:
            inspect(rows, level, True)
        # The wrong pin must be the reason for rejection.
        except ValueError as error:
            require(str(error) == "trusted genesis", "unexpected rejection")
        # No implicit fixture fallback can be allowed.
        else:
            raise ValueError("untrusted genesis accepted")
        old = inspect(prior, level, True, expected_genesis=PIN)
        node = inspect(rows, level, True, expected_genesis=PIN)
        compare(old, node)
        require(old["best"] == old["finalized"] == node["best"] == node["finalized"], "heads")
        require(node["history"][node["finalized"]]["slot"] == 12, "missing boundary finality")
        require(old["history"] == node["history"], "history changed on restart")
        require(node["position"] == index, "wrong local identity")
        require(sorted(b["slot"] for b in node["history"].values()) == [0, 11, 12], "wrong signed path")
        ballots(prior, old, (11, 12))
        ballots(rows, node, (11, 12))
        original = [(1, 385), (2, 385)]
        boundary = [(1, 834), (2, 834)]
        # Reopen the selected but unfinalized boundary without a stale signature.
        if paused:
            selected = read_stopped(base / f"{index}.selected")
            before = inspect(selected, level, True, expected_genesis=PIN)
            compare(before, old)
            require(before["best"] == old["finalized"], "missing selected boundary")
            require(before["history"][before["finalized"]]["slot"] == 11, "wrong pre-vote finality")
            ballots(selected, before, (11,))
            greetings(base / f"{index}.early", index, False, before, selected, original, True)
        calls = boundary if paused else original + boundary
        first = greetings(base / f"{index}.first", index, False, old, prior, calls)
        second = greetings(base / f"{index}.err", index, True, node, rows, [])
        print(index, first, second)
        nodes.append(node)
    require(all(n["history"] == nodes[0]["history"] for n in nodes), "different histories")
    result = agreement(nodes)
    print(result["slot"], result["finalized"], result["root"], result["checked_signatures"])


def main():
    """Run on a fresh directory using the opt-in public epoch image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--paused", type=Path)
    args = parser.parse_args()
    base = args.runtime.resolve()
    launch(args.binary, base, args.paused)
    verify(base, args.level, args.paused)


# Avoid starting owners during imports.
if __name__ == "__main__":
    main()
