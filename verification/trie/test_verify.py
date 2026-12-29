# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated adapter checks. These require no external vectors."""

import unittest
from unittest.mock import MagicMock

import verify


class AdapterTests(unittest.TestCase):
    def test_digest_precedes_json(self):
        """Reject changed bytes before JSON decoding can fail."""
        root = MagicMock()
        (root / verify.GENESIS).read_bytes.return_value = b"invalid JSON"
        with self.assertRaisesRegex(ValueError, "unchanged file"):
            verify.load_file(root, verify.GENESIS)

    def test_raw_entries(self):
        """Preserve embedded zeros and enforce unique exact-width fields."""
        pair = {"key": "0x" + "01" * 31, "value": "0x000100"}
        state = {"keyvals": [pair], "state_root": "0x" + "02" * 32}
        self.assertEqual(verify.snapshot(state), ({bytes([1]) * 31: b"\0\1\0"}, bytes([2]) * 32))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify.snapshot(dict(state, keyvals=[pair, pair]))
        with self.assertRaisesRegex(ValueError, "length"):
            verify.snapshot(dict(state, state_root="0x00"))
        pair["key"] += "00"
        with self.assertRaisesRegex(ValueError, "length"):
            verify.snapshot(state)

    def test_legacy_width_and_collision(self):
        """Reject lossy projections and malformed legacy keys."""
        prefix = "ab" * 31
        case = {"input": {prefix: ""}, "output": "00" * 32}
        with self.assertRaisesRegex(ValueError, "length"):
            verify.legacy_snapshot(case)
        case["input"] = {prefix + "01": "", prefix + "02": "00"}
        with self.assertRaisesRegex(ValueError, "colliding"):
            verify.legacy_snapshot(case)

    def test_empty_values_are_edits(self):
        """Distinguish empty insertions and replacements from deletions."""
        edits, counts = verify.diff({1: b"", 2: b"x", 3: b""}, {4: b"", 2: b"", 3: b""})
        self.assertEqual(counts, (1, 1, 1))
        self.assertEqual(edits, [(1, b""), (2, b""), (4, b"")])
