# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check trace framing and historical finality without starting processes."""

import struct
import unittest
from unittest.mock import Mock

from repeated import PIN, policies, proof_map, proof_votes, quorum, released, schedule, trace


class TraceTest(unittest.TestCase):
    """Use a signed-store shaped journal after the archive validation step."""

    def setUp(self):
        """One observed finality change advances from the anchor to slot 36."""
        self.tip = bytes(range(32))
        self.rows = {b"RXGJ" + struct.pack("<Q", 40): bytes(132) + self.tip}
        self.node = dict(position=5, revision=42, best=self.tip.hex(), finalized=self.tip.hex(),
                         rosters={0: list(range(6)), 1: [1, 0, 2, 3, 4, 5]},
                         history={PIN.hex(): dict(slot=0, parent=None),
                                  self.tip.hex(): dict(slot=36, parent=PIN.hex())})
        self.final = self.sample(110, 42, self.tip)

    def sample(self, stamp, revision, final, owner=5):
        """Encode one complete native head observation."""
        return struct.pack("<QQQQ32s32s", 200, stamp, revision, owner, self.tip, final)

    def parse(self, data):
        """Supply exact bytes in place of an already closed trace."""
        path = Mock()
        path.read_bytes.return_value = data
        return trace(path, self.rows, self.node)

    def test_epoch_three(self):
        """Keep greetings, policy revision, signing and optional samples distinct."""
        events = struct.pack("<QQQQQQ", 37, 40, 103, 0, 3, 385)
        parsed = self.parse(self.sample(100, 40, self.tip) + events + self.final)
        self.assertEqual(parsed, [(37, 40), (103, 0), (3, 385)])
        policies(parsed + [(103, 3), (103, 4)], self.rows, self.node, [3])
        # The old peer at pin one is no longer in the restored grid.
        for extra in ([], [(103, 3), (103, 4), (103, 1)]):
            with self.assertRaises(RuntimeError):
                policies(parsed + extra, self.rows, self.node, [3])
        with self.assertRaises(RuntimeError):
            self.parse(self.sample(100, 38, PIN) + events + self.final)

    def test_head_ancestry(self):
        """An authentic final hash cannot be paired with a best head behind it."""
        sample = self.sample(100, 40, self.tip)
        with self.assertRaisesRegex(RuntimeError, "best behind finalized"):
            self.parse(sample[:32] + PIN + self.tip + self.final)
        self.assertEqual(self.parse(self.sample(100, 38, PIN) + self.final), [])

    def test_bad_trace(self):
        """Reject truncated, misattributed and regressing reads even with a valid suffix."""
        # A complete final sample cannot excuse an invalid preceding observation.
        for sample in (self.sample(100, 38, self.tip), self.sample(120, 41, self.tip),
                       self.sample(100, 41, self.tip, 4), self.final, struct.pack("<QQ", 2, 3)):
            with self.assertRaises(RuntimeError):
                self.parse(sample + self.final)
        # Truncation includes a missing whole sample as well as a partial pair.
        for size in (0, 8, 16, 95):
            with self.assertRaises(RuntimeError):
                self.parse(self.final[:size])

    def test_early_policy(self):
        """A correct epoch label cannot replace grace or durable finality."""
        # The boundary can be selected before the decision is published.
        for event in ((36, 40), (37, 39)):
            with self.assertRaises(RuntimeError):
                policies([event, (103, 0), (103, 3), (103, 4)], self.rows, self.node, [3])

    def test_handoff(self):
        """The outgoing proof and incoming selector disagree at the handoff."""
        rows = {}
        # Put the two proof revisions on different sides of a low-byte rollover.
        for revision, election, number, base, target in ((256, 1, 1, self.tip, PIN),
                                                         (255, 0, 14, PIN, self.tip)):
            key = b"RXGJ" + struct.pack("<Q", revision)
            item = bytes(84) + struct.pack("<QQ", 1, 1) + bytes(32) + target + bytes(32) + b"\x02"
            rows[key] = item + bytes(37) + struct.pack("<QQ", election, number) + base + bytes(32)
        self.assertEqual([item[:4] for item in proof_map(rows)], [(0, 14, PIN, self.tip), (1, 1, self.tip, PIN)])

    def test_support(self):
        """A child supports its ancestor. A sibling cannot enter this panel."""
        history = {"base": dict(parent=None), "tip": dict(parent="base"), "other": dict(parent="base")}
        votes = dict.fromkeys(range(5), "tip")
        quorum(history, votes, "base", "tip")
        # Four descendants and a vote for the parent cannot finalize the child.
        votes[4] = "base"
        with self.assertRaises(RuntimeError):
            quorum(history, votes, "tip", "tip")
        # A stray fork remains invalid even with enough other supporters.
        votes[5] = "other"
        with self.assertRaises(RuntimeError):
            quorum(history, votes, "base", "tip")

    def test_compact_proof(self):
        """Count a signing position at most once in the compact evidence."""
        prefix = bytes(181) + struct.pack("<H", 5)
        rows = [struct.pack("<H", i) + bytes(128) for i in range(5)]
        self.assertEqual(len(proof_votes(prefix + b"".join(rows))), 5)
        with self.assertRaises(RuntimeError):
            proof_votes(prefix + b"".join(rows[:4] + rows[:1]))

    def test_release_window(self):
        """A missing pre-restart admission cannot be replaced by a restart event."""
        rounds = [(0, 14, 24)] + [(1, n, 24 + n) for n in range(1, 34)]
        events = [(tag, n) for n in range(1, 34) for tag in (201, 202)]
        self.assertEqual(released(events, [], rounds), 66)
        self.assertEqual(released(events[:-2], [], rounds[:-1]), 64)
        # Reject a gap, duplicate or reordered release and a second publication.
        for first, second in ((events[:-1], events[-1:]), (events + events[-1:], []),
                              (events[::-1], []), (events, events[:1])):
            with self.assertRaises(RuntimeError):
                released(first, second, rounds)

    def test_epoch_five(self):
        """Use the same reordered neighbors after the fifth boundary."""
        self.node["history"][self.tip.hex()]["slot"] = 61
        events = [(67, 42), (105, 0), (105, 3), (105, 4)]
        path = Mock()
        path.read_bytes.return_value = self.final + b"".join(struct.pack("<QQ", *e) for e in events)
        with self.assertRaises(RuntimeError):
            trace(path, self.rows, self.node, 61)
        path.read_bytes.return_value += b"".join(struct.pack("<QQ", 210 + i, 0) for i in range(5))
        policies(trace(path, self.rows, self.node, 61), self.rows, self.node, [5])
        with self.assertRaises(RuntimeError):
            trace(path, self.rows, self.node)

    def test_rounds(self):
        """A finalized ancestor may lack a direct decision, a round cannot be missing."""
        slots = {i: bytes([i]) for i in [0, *range(11, 38)]}
        proofs = [(0, i - 10, slots[0], slots[i], None) for i in range(11, 25)]
        proofs += [(1, n, slots[24], slots[i], None) for n, i in enumerate((25, 30, 36, 37), 1)]
        self.assertEqual(schedule(proofs, slots, False), [1, 5])
        with self.assertRaises(RuntimeError):
            schedule(proofs, slots, True)
        with self.assertRaises(RuntimeError):
            schedule(proofs[:-3] + proofs[-2:], slots, False)
        with self.assertRaises(RuntimeError):
            schedule(proofs[:-2] + [(1, 3, slots[24], slots[37], None)], slots, False)


# Importing this module must not start a test run.
if __name__ == "__main__":
    unittest.main()
