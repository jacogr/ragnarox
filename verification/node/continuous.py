# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run six autonomous Tiny validators through one or more live epoch boundaries."""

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
            # Begin during slot eleven and stop after the checkpoint delivery window.
            else:
                require(time.time() < epoch + 72, "late startup")
                until(epoch + deadline, children)
    # Clear all published PIDs after stack cleanup on every exit path.
    finally:
        publish(base, [None] * 6)


def launch(binary, base, stop=25):
    """Retain stopped archives and separate callback traces around a cold restart."""
    commands, epoch = prepare_live(binary, base)
    # Keep both process sessions under one observer lifetime.
    try:
        run(base, commands, epoch, False, stop * 6 + 36)
        # Snapshot only after all six writers have closed.
        for index in range(6):
            (base / f"{index}.err").rename(base / f"{index}.first")
            shutil.copytree(base / str(index), base / f"{index}.closed")
        run(base, commands, epoch, True)
    # End observation even on launch or copy failure. This marker never certifies success.
    finally:
        (base / "finished").touch()


def reservations(rows, node, stop=25):
    """Match every completed local signature to its scheduled position and target."""
    history = node["history"]
    slots = {block["slot"]: bytes.fromhex(h) for h, block in history.items()}
    require(sorted(slots) == [0, *range(11, stop + 1)] and len(history) == stop - 9, "missed slot or sibling")
    require(node["best"] == node["finalized"] == slots[stop].hex(), "missing finality")
    previous = PIN
    # Every produced block must be a finalized descendant, including the first rollover.
    for slot in range(11, stop + 1):
        require(history[slots[slot].hex()]["parent"] == previous.hex(), "broken ancestry")
        previous = slots[slot]
    require(node["rosters"] == {0: list(range(6)), 1: [1, 0, 2, 3, 4, 5]}, "wrong electorate")
    require(node["safety"]["cursor"] == [1, stop - 23], "wrong voting cursor")
    require(len(node["safety"]["votes"]) == 2 * (stop - 10), "unexpected local vote count")
    proofs = []
    calls = []
    # The outgoing set finalizes the change before the new set votes on its child.
    for slot in range(11, stop + 1):
        election, number = (0, slot - 10) if slot <= 24 else (1, slot - 24)
        base = PIN if election == 0 else slots[24]
        proofs.append((election, number, base, slots[slot]))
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
    require(proof_map(rows) == proofs, "wrong decision sequence")
    return calls


def proof_map(rows):
    """Match the signed domain of each proof separately from the resulting selector."""
    decisions = sorted((int.from_bytes(key[4:], "little"), item) for key, item in rows.items()
                       if len(key) == 12 and key.startswith(b"RXGJ") and item[196] >= 2)
    result = []
    # The compact proof follows the fixed journal prefix. The stopped audit checks its signatures.
    for _, item in decisions:
        wire = item[197:]
        election, number = struct.unpack_from("<QQ", wire, 37)
        result.append((election, number, wire[53:85], item[132:164]))
    return result


def finalized_at(rows, revision):
    """Read the latest validated journal anchor available at the observed revision."""
    key = max((key for key in rows if len(key) == 12 and key.startswith(b"RXGJ") and
               int.from_bytes(key[4:], "little") <= revision),
              key=lambda key: int.from_bytes(key[4:], "little"), default=None)
    return PIN.hex() if key is None else rows[key][132:164].hex()


def neighbors(owner, order):
    """Return original peer identities in the same Tiny grid row or column."""
    local = order.index(owner)
    return {peer for index, peer in enumerate(order) if peer != owner and
            (index // 2 == local // 2 or index % 2 == local % 2)}


def policies(events, rows, node, expected):
    """Match each policy change to the most recent finalized target at that revision."""
    fresh = expected[0] == 1
    policy = 0 if fresh else None
    original = neighbors(node["position"], node["rosters"][0])
    active = neighbors(node["position"], node["rosters"][1])
    allowed = [original, original | active, original | active, active]
    changes = []
    greetings = set()
    # Ignore signer calls here. Their order and sizes are checked separately.
    for tag, value in events:
        # A listener may use only the last policy installed in this process.
        if 100 <= tag <= 103:
            require(tag - 100 == policy and value in allowed[policy], "wrong greeting")
            greetings.add((policy, value))
        # A change records the wall slot and the durable revision used for both listeners.
        elif tag not in (3, 4):
            policy, offset = divmod(tag, 12)
            require(offset and value <= node["revision"], "premature policy")
            target = finalized_at(rows, value)
            slot = node["history"][target]["slot"]
            require(slot <= tag and slot // 12 == policy, "unfinalized policy")
            # A fresh panel must cross each boundary at the first eligible slot.
            if fresh:
                require(offset == 1 and slot == tag - 1, "late policy")
            changes.append(policy)
    require(changes == expected, "wrong policy sequence")
    # A running listener can retain established connections across updates.
    if fresh:
        require({peer for epoch, peer in greetings if epoch == 0} == original, "initial peers")
        require({peer for epoch, peer in greetings if epoch <= 1} == allowed[1], "expanded peers")
    # A cold start must acquire every connection under the restored policy.
    else:
        require({peer for _, peer in greetings} == allowed[policy], "restored peers")


def trace(path, rows, node, extended):
    """Separate passive head samples from signing and listener events."""
    data = path.read_bytes()
    events = []
    history = node["history"]
    sample = None
    offset = 0
    # Each extended head sample occupies 96 bytes. All other events use 16.
    while offset < len(data):
        require(len(data) - offset >= 16, "truncated event")
        tag, value = struct.unpack_from("<QQ", data, offset)
        offset += 16
        # The monotonic timestamp records the read, never packet arrival.
        if extended and tag == 200:
            require(len(data) - offset >= 80, "truncated head sample")
            revision, position, best, final = struct.unpack_from("<QQ32s32s", data, offset)
            offset += 80
            require(position == node["position"], "wrong trace owner")
            require(best.hex() in history and final.hex() in history, "unknown trace hash")
            require(0 < revision <= node["revision"], "unknown trace revision")
            require(final.hex() == finalized_at(rows, revision), "wrong trace finality")
            # Sampled revisions may skip intermediate publications.
            if sample:
                require(sample[0] <= value and sample[1] < revision, "regressed trace")
            sample = value, revision, best.hex(), final.hex()
            continue
        # Normalize the original greetings without confusing epoch three with a prevote.
        if not extended and tag <= 2:
            tag += 100
        require(tag in (3, 4) or 13 <= tag < 48 or 100 <= tag <= 103, "unknown event")
        events.append((tag, value))
    # Each restarted owner must read the same finalized head again.
    if extended:
        require(sample and sample[1:] == (node["revision"], node["best"], node["finalized"]),
                "missing final sample")
    return events


def verify(base, level, stop=25):
    """Reconcile both stopped sessions with the native signer and listener traces."""
    nodes = []
    # Each independent writer must have reached the same finalized branch before restart.
    for index in range(6):
        prior = read_stopped(base / f"{index}.closed")
        rows = read_stopped(base / str(index))
        require(rows == prior, "restart changed the archive")
        node = inspect(rows, level, True, expected_genesis=PIN, rotating=True)
        require(node["position"] == index, "wrong original identity")
        calls = reservations(rows, node, stop)
        first = trace(base / f"{index}.first", rows, node, stop == 37)
        second = trace(base / f"{index}.err", rows, node, stop == 37)
        require([event for event in first if event[0] in (3, 4)] == calls, "wrong signer callbacks")
        require(not any(tag in (3, 4) for tag, _ in second), "repeated signing")
        policies(first, rows, node, list(range(1, stop // 12 + 1)))
        policies(second, rows, node, [stop // 12])
        nodes.append(node)
    require(all(n["history"] == nodes[0]["history"] for n in nodes), "different signed histories")
    result = agreement(nodes)
    require(result["unique_votes"] == 12 * (stop - 10), "incomplete vote coverage")
    print(level, result["slot"], result["finalized"], result["root"], result["unique_votes"])
    print("missing retained copies by receiver", result["missing"])


def main():
    """Create one new process panel and verify it after shutdown."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--stop", type=int, choices=(25, 37), default=25)
    args = parser.parse_args()
    base = args.runtime.resolve()
    launch(args.binary.resolve(), base, args.stop)
    verify(base, args.level, args.stop)


# Importing the lifecycle helpers must never start validators.
if __name__ == "__main__":
    main()
