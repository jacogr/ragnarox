# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run six autonomous Tiny validators through the first active roster change."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import struct
import time

from epochgrid import PIN, digest, prepare_grid
from panel import agreement, inspect, owner, read_stopped, ready, require, until


def prepare_live(binary, base, epoch_offset=-66):
    """Provide one pinned genesis, private directories and a common slot clock."""
    commands, epoch = prepare_grid(binary, base, epoch_offset)
    (base / "epoch").write_text(str(epoch))
    publish(base, [None] * 6)
    return commands, epoch


def publish(base, children):
    """Atomically expose the six process identities in original validator order."""
    require(len(children) == 6, "wrong validator count")
    ids = [child.pid if child is not None and child.poll() is None else None for child in children]
    temporary = base / "processes.tmp"
    temporary.write_text(json.dumps(ids))
    temporary.replace(base / "processes.json")


def run(base, commands, epoch, restart, deadline=186):
    """Leave author selection, votes and network delivery entirely to the nodes."""
    # The stack owns each started child even if a later launch or readiness check fails.
    try:
        with ExitStack() as stack:
            children = [stack.enter_context(owner(command)) for command in commands]
            publish(base, children)
            # All six sockets must be ready before timing the panel.
            for child in children:
                ready(child)
            # Reopen the same six stores and wait for restored peer traffic.
            if restart:
                until(time.time() + 8, children)
            # Begin during slot eleven and stop after slot twenty-five.
            else:
                require(time.time() < epoch + 72, "late startup")
                until(epoch + deadline, children)
    # Clear all published PIDs after stack cleanup on every exit path.
    finally:
        publish(base, [None] * 6)


def launch(binary, base, deadline=186):
    """Retain stopped archives and separate callback traces around a cold restart."""
    commands, epoch = prepare_live(binary, base)
    # Keep both process sessions under one observer lifetime.
    try:
        run(base, commands, epoch, False, deadline)
        # Snapshot only after all six writers have closed.
        for index in range(6):
            (base / f"{index}.err").rename(base / f"{index}.first")
            shutil.copytree(base / str(index), base / f"{index}.closed")
        run(base, commands, epoch, True)
    # End observation even on launch or copy failure. This marker never certifies success.
    finally:
        (base / "finished").touch()


def reservations(rows, node):
    """Match every completed local signature to its scheduled position and target."""
    history = node["history"]
    slots = {block["slot"]: bytes.fromhex(h) for h, block in history.items()}
    require(sorted(slots) == [0, *range(11, 26)] and len(history) == 16, "missed slot or sibling")
    require(node["best"] == node["finalized"] == slots[25].hex(), "missing finality")
    require(node["rosters"] == {0: list(range(6)), 1: [1, 0, 2, 3, 4, 5]}, "wrong electorate")
    require(node["safety"]["cursor"] == [1, 2], "wrong voting cursor")
    require(len(node["safety"]["votes"]) == 30, "unexpected local vote count")
    calls = []
    # The outgoing set finalizes the change before the new set votes on its child.
    for slot in range(11, 26):
        election, number = (0, slot - 10) if slot <= 24 else (1, 1)
        voter = node["rosters"][election].index(node["position"])
        link = rows[b"H" + slots[slot]]
        # Both signed phases must cover the exact admitted header and posterior.
        for phase in (1, 2):
            suffix = struct.pack("<QQB", election, number, phase)
            keys = [k for k in rows if len(k) == 50 and k[:1] == b"G" and k[33:] == suffix]
            require(len(keys) == 1, "wrong local reservation address")
            raw = rows[keys[0]]
            message = b"RXGV1" + PIN + suffix + struct.pack("<H", voter) + link[64:-32] + link[:32]
            require(len(raw) == 246 and raw[118:150] == digest(message), "wrong local vote target")
            calls.append((phase + 2, len(message)))
    return calls


def policies(events, rows, node, expected):
    """Match each policy change to the most recent finalized target at that revision."""
    policy = 0 if expected == [1, 2] else None
    changes = []
    greetings = set()
    # Ignore signer calls here. Their order and sizes are checked separately.
    for tag, value in events:
        # A listener may use only the last policy installed in this process.
        if tag <= 2:
            require(tag == policy and value < 6 and value != node["position"], "wrong greeting")
            greetings.add((policy, value))
        # A change records the wall slot and the durable revision used for both listeners.
        elif tag not in (3, 4):
            policy, offset = divmod(tag, 12)
            require(offset and value <= node["revision"], "premature policy")
            decision = max((key for key in rows if key.startswith(b"RXGJ") and
                            int.from_bytes(key[4:], "little") <= value),
                           key=lambda key: int.from_bytes(key[4:], "little"))
            target = rows[decision][132:164].hex()
            slot = node["history"][target]["slot"]
            require(slot <= tag and slot // 12 == policy, "unfinalized policy")
            changes.append(policy)
    require(changes == expected, "wrong policy sequence")
    require(greetings, "missing authenticated greeting")


def verify(base, level):
    """Reconcile both stopped sessions with the native signer and listener traces."""
    nodes = []
    # Each independent writer must have reached the same finalized branch before restart.
    for index in range(6):
        prior = read_stopped(base / f"{index}.closed")
        rows = read_stopped(base / str(index))
        require(rows == prior, "restart changed the archive")
        node = inspect(rows, level, True, expected_genesis=PIN, rotating=True)
        require(node["position"] == index, "wrong original identity")
        calls = reservations(rows, node)
        first = list(struct.iter_unpack("<QQ", (base / f"{index}.first").read_bytes()))
        second = list(struct.iter_unpack("<QQ", (base / f"{index}.err").read_bytes()))
        require([event for event in first if event[0] in (3, 4)] == calls, "wrong signer callbacks")
        require(not any(tag in (3, 4) for tag, _ in second), "repeated signing")
        policies(first, rows, node, [1, 2])
        policies(second, rows, node, [2])
        nodes.append(node)
    require(all(n["history"] == nodes[0]["history"] for n in nodes), "different signed histories")
    result = agreement(nodes)
    require(result["unique_votes"] == 180, "incomplete vote coverage")
    print(level, result["slot"], result["finalized"], result["root"], result["unique_votes"])
    print("missing retained copies by receiver", result["missing"])


def main():
    """Create one new process panel and verify it after shutdown."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    args = parser.parse_args()
    base = args.runtime.resolve()
    launch(args.binary.resolve(), base)
    verify(base, args.level)


# Importing the lifecycle helpers must never start validators.
if __name__ == "__main__":
    main()
