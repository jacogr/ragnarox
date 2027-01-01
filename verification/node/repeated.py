# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run six autonomous Tiny validators through three or five epoch boundaries."""

import argparse
from pathlib import Path
import struct

from continuous import launch
from epochgrid import PIN, digest
from panel import agreement, inspect, read_stopped, require
from restart import descends


def quorum(history, votes, target, tip):
    """Count distinct supported votes on this finalized branch, including descendants."""
    support = 0
    # The storage verifier already authenticated each voter and posterior.
    for vote in votes.values():
        require(descends(history, tip, vote), "off-branch vote")
        support += descends(history, vote, target)
    require(support >= 5, "insufficient ancestry support")


def schedule(proofs, slots, strict):
    """Keep the original handoff and require consecutive rounds through the final tip."""
    path = {target: slot for slot, target in slots.items()}
    end = max(slots)
    prior = 0
    next_round = [1, 1]
    # The outgoing domain includes the change itself. Its first child starts set one.
    for election, number, base, target, _ in proofs:
        slot = path[target]
        require(prior < slot and election == int(slot > 24), "wrong decision domain")
        require(base == slots[24 if election else 0], "wrong proof base")
        require(number == next_round[election], "missing round")
        # Keep the first panel exact. Later rounds may finalize several ancestors.
        if strict or prior < 25:
            require(slot == (prior + 1 if prior else 11), "missing checkpoint decision")
        # Slot 36 must be observed before the active grid is restored.
        else:
            require(not prior < 36 < slot, "missing boundary decision")
        next_round[election] += 1
        prior = slot
    require(prior == end, "missing final decision")
    return [1, next_round[1]]


def reservations(rows, node, strict, stop=37):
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
    proofs = proof_map(rows)
    require(node["safety"]["cursor"] == schedule(proofs, slots, strict), "wrong voting cursor")
    require(len(node["safety"]["votes"]) == 2 * len(proofs), "unexpected local vote count")
    local = {k[33:]: v for k, v in rows.items() if len(k) == 50 and k[:1] == b"G"}
    require(len(local) == 2 * len(proofs), "wrong local reservation count")
    calls = []
    decisions = []
    # Match each owner's signed reservation to its own retained signed wire.
    for election, number, base, target, proof in proofs:
        voter = node["rosters"][election].index(node["position"])
        domain = struct.pack("<QQ", election, number)
        require(proof[85:117] == rows[b"H" + base][:32], "wrong proof base root")
        decisions.append((election, number, history[target.hex()]["slot"]))
        # A prevote can target a later child than the supported precommit.
        for phase in (1, 2):
            votes = {}
            # Only retained wires in the current phase contribute to local support.
            for index in range(6):
                key = b"L" + domain + struct.pack("<HB", index + 6 * (phase - 1), 0)
                # A missing delivery contributes no support.
                if key in rows:
                    wire = rows[key]
                    votes[index] = digest(wire[56:-96]).hex()
                    # The local wire must preserve its exact call and signature.
                    if index == voter:
                        address = domain + bytes([phase])
                        raw = local.get(address, b"")
                        require(len(raw) == 246 and raw[118:150] == digest(wire[:-64]) and
                                raw[150:214] == wire[-64:], "wrong reservation")
                        calls.append((phase + 2, len(wire) - 64))
            require(voter in votes, "missing local ballot")
            require(descends(history, votes[voter], base.hex()), "wrong voting branch")
            # The strict diagnostic also requires each phase to target its own slot.
            if strict or not election:
                require(votes[voter] == target.hex(), "unexpected phase target")
            quorum(history, votes, target.hex(), node["finalized"])
            # Each local precommit needs a supporting prevote quorum at its own target.
            if phase == 1:
                prevotes = votes
            # The two phases need independent support on the same ancestry.
            else:
                quorum(history, prevotes, votes[voter], node["finalized"])
        quorum(history, proof_votes(proof), target.hex(), node["finalized"])
    return calls, decisions


def proof_votes(proof):
    """Read the actual compact precommit list after the stopped signature audit."""
    count = int.from_bytes(proof[181:183], "little")
    require(len(proof) == 183 + count * 130, "wrong proof size")
    votes = {}
    # Restrict the panel to one vote per position and canonical order.
    for at in range(183, len(proof), 130):
        voter = int.from_bytes(proof[at:at + 2], "little")
        require(max(votes, default=-1) < voter < 6, "wrong proof voter")
        votes[voter] = proof[at + 2:at + 34].hex()
    return votes


def proof_map(rows):
    """Match the signed domain of each proof separately from the resulting selector."""
    decisions = sorted((int.from_bytes(key[4:], "little"), item) for key, item in rows.items()
                       if len(key) == 12 and key.startswith(b"RXGJ") and item[196] >= 2)
    result = []
    # The compact proof follows the fixed journal prefix. The stopped audit checks its signatures.
    for _, item in decisions:
        require(item[196] == 2, "unexpected catch-up proof")
        wire = item[197:-32]
        election, number = struct.unpack_from("<QQ", wire, 37)
        result.append((election, number, wire[53:85], item[132:164], wire))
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


def policies(events, rows, node, expected, strict=True):
    """Match each policy change to the most recent finalized target at that revision."""
    fresh = expected[0] == 1
    policy = 0 if fresh else None
    original = neighbors(node["position"], node["rosters"][0])
    active = neighbors(node["position"], node["rosters"][1])
    allowed = [original, original | active, original | active] + [active] * (expected[-1] - 2)
    changes = []
    greetings = set()
    # Ignore signer calls here. Their order and sizes are checked separately.
    for tag, value in events:
        # A listener may use only the last policy installed in this process.
        if 100 <= tag <= 100 + expected[-1]:
            require(tag - 100 == policy and value in allowed[policy], "wrong greeting")
            greetings.add((policy, value))
        # A change records the wall slot and the durable revision used for both listeners.
        elif tag not in (3, 4, 201, 202):
            policy, offset = divmod(tag, 12)
            require(offset and value <= node["revision"], "premature policy")
            target = finalized_at(rows, value)
            slot = node["history"][target]["slot"]
            require(slot <= tag and slot // 12 == policy, "unfinalized policy")
            # A fresh panel must use the boundary itself after the grace period.
            if fresh:
                require(slot == policy * 12, "wrong boundary")
                require(offset == 1 or (not strict and policy >= 3), "late policy")
            changes.append(policy)
    require(changes == expected, "wrong policy sequence")
    # A running listener can retain established connections across updates.
    if fresh:
        require({peer for epoch, peer in greetings if epoch == 0} == original, "initial peers")
        require({peer for epoch, peer in greetings if epoch <= 1} == allowed[1], "expanded peers")
    # A cold start must acquire every connection under the restored policy.
    else:
        require({peer for _, peer in greetings} == allowed[policy], "restored peers")


def trace(path, rows, node, stop=37):
    """Separate passive head samples from signing and listener events."""
    data = path.read_bytes()
    # Only the release window adds five final queue records.
    if stop == 61:
        require(len(data) >= 80, "missing shutdown")
        pending = {}
        # The local transport pin is excluded even when the roster changes.
        for pin in range(6):
            # No owner sends to itself.
            if pin == node["position"]:
                continue
            tag, value = struct.unpack_from("<QQ", data, len(data) - 80 + len(pending) * 16)
            require(tag == 210 + pin and value < 8192 and (value & 255) <= 64, "wrong shutdown")
            pending[pin] = value
        print(path.name, "active queue flags", pending)
        data = data[:-80]
    events = []
    history = node["history"]
    epochs = stop // 12
    sample = None
    offset = 0
    # Each extended head sample occupies 96 bytes. All other events use 16.
    while offset < len(data):
        require(len(data) - offset >= 16, "truncated event")
        tag, value = struct.unpack_from("<QQ", data, offset)
        offset += 16
        # The monotonic timestamp records the read, never packet arrival.
        if tag == 200:
            require(len(data) - offset >= 80, "truncated head sample")
            revision, position, best, final = struct.unpack_from("<QQ32s32s", data, offset)
            offset += 80
            require(position == node["position"], "wrong trace owner")
            require(best.hex() in history and final.hex() in history, "unknown trace hash")
            require(descends(history, best.hex(), final.hex()), "best behind finalized")
            require(0 < revision <= node["revision"], "unknown trace revision")
            require(final.hex() == finalized_at(rows, revision), "wrong trace finality")
            # Sampled revisions may skip intermediate publications.
            if sample:
                require(sample[0] <= value and sample[1] < revision, "regressed trace")
            sample = value, revision, best.hex(), final.hex()
            continue
        # Both listeners activate from the most recent local read.
        if 13 <= tag < (epochs + 1) * 12:
            require(sample and sample[1] == value, "wrong policy revision")
        release = stop == 61 and tag in (201, 202)
        require(release or tag in (3, 4) or 13 <= tag < (epochs + 1) * 12 or
                100 <= tag <= 100 + epochs, "unknown event")
        events.append((tag, value))
    # Each restarted owner must read the same finalized head again.
    require(sample and sample[1:] == (node["revision"], node["best"], node["finalized"]),
            "missing final sample")
    return events


def released(first, second, decisions):
    """Match the two admitted phases per set-one round to the first lifetime."""
    expected = [(200 + phase, number) for election, number, _ in decisions
                if election == 1 for phase in (1, 2)]
    actual = [event for event in first if event[0] in (201, 202)]
    require(actual == expected, "wrong release sequence")
    require(not any(tag in (201, 202) for tag, _ in second), "release after restart")
    return len(actual)


def verify(base, level, strict=False, stop=37):
    """Reconcile both stopped sessions with the native signer and listener traces."""
    require(stop in (37, 61), "unsupported checkpoint")
    epoch = stop // 12
    counts = []
    nodes = []
    rounds = []
    # Each independent writer must have reached the same finalized branch before restart.
    for index in range(6):
        prior = read_stopped(base / f"{index}.closed")
        rows = read_stopped(base / str(index))
        require(rows == prior, "restart changed the archive")
        node = inspect(rows, level, True, expected_genesis=PIN, rotating=True)
        require(node["position"] == index, "wrong original identity")
        calls, decisions = reservations(rows, node, strict, stop)
        rounds.append(decisions)
        first = trace(base / f"{index}.first", rows, node, stop)
        second = trace(base / f"{index}.err", rows, node, stop)
        require([event for event in first if event[0] in (3, 4)] == calls, "wrong signer callbacks")
        require(not any(tag in (3, 4) for tag, _ in second), "repeated signing")
        # A cold reconstruction cannot contribute to capacity coverage.
        if stop == 61:
            counts.append(released(first, second, decisions))
        policies(first, rows, node, list(range(1, epoch + 1)), strict)
        policies(second, rows, node, [epoch])
        nodes.append(node)
    require(all(n["history"] == nodes[0]["history"] for n in nodes), "different signed histories")
    require(all(r == rounds[0] for r in rounds), "different decisions")
    print("set, round, decided slot", rounds[0])
    result = agreement(nodes)
    require(result["unique_votes"] == 12 * len(rounds[0]), "incomplete vote coverage")
    print(level, result["slot"], result["finalized"], result["root"], result["unique_votes"])
    print("missing retained copies by receiver", result["missing"])
    # Report valid finality separately when jumps avoid release pressure.
    if counts:
        print("pre-restart set-one admissions by owner", counts)
        require(min(counts) >= 65, "finality passed without crossing release 65")


def main():
    """Create one new process panel and verify it after shutdown."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    parser.add_argument("--one-per-slot", action="store_true")
    parser.add_argument("--stop", type=int, choices=(37, 61), default=37)
    args = parser.parse_args()
    base = args.runtime.resolve()
    launch(args.binary.resolve(), base, deadline=6 * args.stop + 36)
    verify(base, args.level, args.one_per_slot, args.stop)


# Importing the lifecycle helpers must never start validators.
if __name__ == "__main__":
    main()
