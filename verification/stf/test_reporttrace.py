#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Focused negative checks for retained evidence and target isolation."""

from collections import Counter
import unittest
from unittest.mock import patch

import reporttrace as trace


class Reports(unittest.TestCase):
    def test_links(self):
        """One lookup can be both genesis and the immediate parent."""
        fields = {"lookup_anchor": "0x" + "11" * 32, "lookup_anchor_slot": 4,
                  "lookup_anchor_state_root": "0x" + "22" * 32}
        item = {"report": {"context": fields}, "slot": 4, "signatures": [0, 1]}
        block = {"header": {"slot": 5}, "extrinsic": {"guarantees": [item], "tickets": []}}
        link = (b"\x11" * 32, 4, b"\x22" * 32, True)
        counts = Counter(incoming_guarantees=1, guarantee_signatures=2)
        trace.evidence(block, [link], counts)
        self.assertEqual((counts["lookup_edges"], counts["parent_lookups"], counts["genesis_lookups"]), (1, 1, 1))
        # Neither an absent edge nor an edge with a different root is usable.
        for records in ([], [(link[0], 4, bytes(32), True)]):
            with self.assertRaises(ValueError):
                trace.evidence(block, records, counts)
        block["header"]["slot"] = 29
        with self.assertRaises(ValueError):
            trace.evidence(block, [link], counts)

    def test_chapters(self):
        """Prevent truncated or extra Safrole outputs reaching the oracle."""
        wire = b"".join(b"\1\0\0\0" + bytes([i]) for i in range(5))
        self.assertEqual(trace.chapters(wire)[11], b"\4")
        # Each chapter must have a nonempty payload and exact framing.
        for invalid in (wire[:-1], wire + b"\0", bytes(4) + wire):
            with self.assertRaises(ValueError):
                trace.chapters(invalid)

    def test_targets(self):
        """An admission failure cannot consult the projection or post-state."""
        data = {"block": {"header": {"slot": 5}}}
        with patch.object(trace, "transition", side_effect=ValueError("admission")) as call, \
                patch.object(trace.stats, "transition") as oracle, patch.object(trace.verify, "snapshot") as snapshot:
            with self.assertRaisesRegex(ValueError, "admission"):
                trace.compare((1, 2, 3, 4), "case", b"block", {}, data, [], [])
            call.assert_called_once_with(1, b"block", {}, 5, [])
            oracle.assert_not_called()
            snapshot.assert_not_called()


# Run focused checks separately from the pinned replay.
if __name__ == "__main__":
    unittest.main()
