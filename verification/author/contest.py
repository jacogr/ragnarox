# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Fill the ticket contest by signed blocks and exercise both epoch branches."""

import argparse
from copy import copy
from pathlib import Path
import tempfile

from assemble import ROOT, linked, propose, digest, commitment, genesis, fixture, ed25519, key, native
from tickets import issue


def draw(seed, slot, n):
    """Read the low little-endian word independently of the native scheduler."""
    return int.from_bytes(digest(seed + slot.to_bytes(4, "little"))[:4], "little") % n


def contest(root, n, epoch):
    """Request one more real ticket than the contest can hold."""
    requests = [((i // 2) % n, i % 2 + 2 * (i // (2 * n))) for i in range(epoch + 1)]
    ring, records = issue(root, n, bytes([2]) * 32, requests)
    tickets = [(output, wire, index) for (wire, output), (index, _) in zip(records, requests, strict=True)]
    return ring, sorted(tickets)


def exercise(fn, engine, n, epoch, keys, ed, ring, tickets):
    """Use a rotated active set, genuine pending commitment and no initial tickets."""
    state, _, offset = genesis(n, False, keys, ed)
    state[key(6)] = b"".join(bytes([i]) * 32 for i in range(4))
    prefix = 1 if n == 6 else 2
    active = state[key(8)]
    # Shift active keys by one complete record. Pending retains the original
    # order, so authors after rotation must resolve their new index.
    state[key(8)] = active[:prefix] + active[prefix + 336:] + active[prefix:prefix + 336]
    identities = [keys[i:i + 32] for i in range(0, len(keys), 32)]
    authors = [(draw(bytes([2]) * 32, slot, n) + 1) % n for slot in range(epoch)]
    schedule = b"".join(identities[i] for i in authors)
    state[key(4)] = state[key(4)][:offset - 145] + ring + bytes([1]) + schedule + bytes(1)
    header = bytes(297)
    # Start with exactly the independently reconstructed genesis root.
    if engine.start(header, state) != commitment(list(state.items())):
        raise ValueError("initial root mismatch")

    def step(chain, slot, index, batch=()):
        """Compare every authored extrinsic, parent snapshot and complete root."""
        before = chain.state.copy(), chain.root, tuple(chain.headers)
        # Present the proofs in descending order without their scores.
        entries = b"".join(row[1] for row in reversed(batch))
        wire = propose(fn, chain, n, slot, identities[index], index, entries)
        # Proposal construction may never mutate even one prior chapter.
        if (chain.state, chain.root, tuple(chain.headers)) != before:
            raise ValueError("proposal mutated prior")
        after, root = chain.step(wire, slot)
        signed = chain.headers[0]
        # All components except tickets are empty.
        if wire[len(signed):] != bytes([len(batch)]) + b"".join(row[1] for row in batch) + bytes(6):
            raise ValueError("unexpected body")
        # Use the independent binary trie for every branch.
        if root != commitment(list(after.items())):
            raise ValueError("posterior root mismatch")
        # Before rotation the fallback key follows the shifted active set.
        if slot < epoch and chain.sealer != identities[index]:
            raise ValueError("wrong pre-rotation fallback key")
        # No reports can accumulate from this ticket-only history.
        if chain.accumulated:
            raise ValueError("unexpected accumulated reports")
        return signed

    cap = 3 if n == 6 else 16
    slot = 0
    # Hold the best ticket back until the initial accumulator fills.
    for i in range(1, epoch + 1, cap):
        slot += 1
        step(engine, slot, authors[slot], tickets[i:i + cap])
    initial = b"".join(output + wire[:1] for output, wire, _ in tickets[1:])
    # Require the entire first contest before displacing its worst ticket.
    if not engine.state[key(4)].endswith(initial):
        raise ValueError("contest did not fill")
    slot += 1
    step(engine, slot, authors[slot], tickets[:1])
    winners = [output + wire[:1] for output, wire, _ in tickets[:-1]]
    # The late submission must displace exactly the largest identifier.
    if not engine.state[key(4)].endswith(b"".join(winners)):
        raise ValueError("unexpected winners")
    ordered = b"".join(x for pair in zip(winners[:epoch // 2], reversed(winners[epoch // 2:])) for x in pair)
    close = 10 if n == 6 else 500
    marker = step(engine, close, authors[close])
    # The contest tail announces the entire outside-in permutation once.
    if marker[100:102 + len(ordered)] != bytes([0, 1]) + ordered:
        raise ValueError("winning marker mismatch")
    # Fork the retained snapshot without sharing mutable state or ancestry.
    skipped = copy(engine)
    skipped.headers = engine.headers.copy()
    skipped.state = engine.state.copy()
    history = engine.state[key(6)][:64]
    adjacent = step(engine, epoch, tickets[0][2])
    # The adjacent branch must leave its sibling at the original parent.
    if skipped.headers[0] != marker or skipped.root != commitment(list(skipped.state.items())):
        raise ValueError("changed sibling parent")
    # The imported ticket includes the winning attempt byte.
    if engine.sealer != winners[0]:
        raise ValueError("wrong stored winner")
    # The same tickets must drive the adjacent epoch's sealer sequence.
    if engine.state[key(4)][offset - 1:offset + len(ordered)] != bytes(1) + ordered:
        raise ValueError("ticketed schedule mismatch")
    fallback = draw(history[32:], 0, n)
    later = step(skipped, 2 * epoch, fallback)
    # Fallback storage records just the elected key.
    if skipped.sealer != identities[fallback]:
        raise ValueError("wrong stored fallback")
    # Even a multi-epoch gap rotates the entropy history only once.
    if skipped.state[key(6)][32:] != engine.state[key(6)][32:]:
        raise ValueError("extra entropy rotation")
    # An entire missed epoch forces fallback and a single rotation.
    if skipped.state[key(4)][offset - 1:offset + 32] != bytes([1]) + identities[fallback]:
        raise ValueError("skipped epoch fallback mismatch")
    pairs = b"".join(k + ed[i * 32:(i + 1) * 32] for i, k in enumerate(identities))
    expected = bytes([1]) + history + active[:prefix] + pairs + bytes(1)
    # Check both branches against the complete pending set.
    for child in (adjacent, later):
        # Epoch markers exclude a simultaneous winner marker.
        if child[100:100 + len(expected)] != expected:
            raise ValueError("epoch marker mismatch")


def main():
    """Amortize external ticket generation across both native builds."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("profile", choices=["tiny", "full"])
    args = parser.parse_args()
    n, epoch = (6, 12) if args.profile == "tiny" else (1023, 600)
    keys = fixture(n)["keys"]
    ed, _ = ed25519(n, b"")
    ring, tickets = contest(args.root, n, epoch)
    # Keep compilation outside the source tree.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            (out / "author").mkdir()
            fn = linked(out / "author", args.root, level, n)
            engine = native(out, args.root, level, full=n == 1023)
            exercise(fn, engine, n, epoch, keys, ed, ring, tickets)
            print(level, n, "signed contest passed")


# Importing this harness has no proving side effects.
if __name__ == "__main__":
    main()
