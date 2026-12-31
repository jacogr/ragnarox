# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline checks for the local checkpoint measurement payloads."""

import unittest

from checkpoint import latency, restore
from payload import changes, natural


class Checkpoint(unittest.TestCase):
    """Exercise map reconstruction independently of SQLite and the trace files."""

    def test_round_trip(self):
        """Keep empty values, multibyte counts and replacement lengths distinct."""
        before = {i.to_bytes(31, "big"): bytes(i) for i in range(129)}
        root = bytes(range(32))
        raw = root + natural(len(before)) + b"".join(k + natural(len(v)) + v for k, v in before.items())
        rows = {}
        self.assertEqual(restore(raw, rows, False), root)
        self.assertEqual(rows, before)
        after = {bytes(31): bytes(16384), bytes([255]) * 31: b""}
        delta, counts = changes(before, after, root)
        self.assertEqual(counts["deletes"], 128)
        self.assertEqual(restore(delta, rows, True), root)
        self.assertEqual(rows, after)

    def test_damage(self):
        """Reject conflicting edits, unknown deletes and alternate framing."""
        root = bytes(32)
        key = bytes(31)
        put = key + natural(0)
        invalid = [b"", root, root + b"\x80\x00\x00", root + b"\0\0\0",
                   root + b"\x02" + put * 2 + b"\0", root + b"\0\x01" + key,
                   root + b"\x01" + put + b"\x01" + key]
        # Never reuse a partially reconstructed map after a malformed payload.
        for data in invalid:
            with self.assertRaises(ValueError):
                restore(data, {}, True)
        delta, _ = changes({}, {key: b"one"}, root)
        # Each strict prefix must be incomplete.
        for end in range(len(delta)):
            with self.assertRaises(ValueError):
                restore(delta[:end], {}, True)

    def test_nearest_rank(self):
        """Select exact percentiles independently of input order."""
        self.assertEqual(latency(range(1000, 0, -1)), {"p50": 500, "p95": 950})


# Keep measurement checks separate from normal CI.
if __name__ == "__main__":
    unittest.main()
