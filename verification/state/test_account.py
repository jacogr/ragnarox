# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated account and opaque record checks without external data."""

from collections import Counter
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import roundtrip


class AccountTests(unittest.TestCase):
    @patch("roundtrip.verify.rebuild")
    def test_account_shape(self, rebuild):
        """Keep opaque ff keys with nonzero padding intact during reconstruction."""
        build = roundtrip.verify.ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as temp:
            lib = roundtrip.native(Path(temp))
            key = bytes.fromhex("ffef00cd00ab0089") + bytes(23)
            entries = {bytes([i]) + bytes(30): bytes(n)
                       for i, n in [(1, 2), (2, 5120), (3, 2), (16, 1)]}
            entries[key] = bytes(105)
            entries[key[:-1] + b"\x01"] = b""
            entries[b"\xff\x00\x01" + bytes(28)] = b"opaque"
            totals = Counter()
            snapshot = entries, bytes(32)
            roundtrip.check(lib, None, "sample", snapshot, totals)
            self.assertEqual(totals, dict(chapters=4, accounts=1, passthrough=2, roots=1))
            rebuild.assert_called_once_with(None, "sample", snapshot, verbose=False)
            entries[key] = bytes(104)
            with self.assertRaisesRegex(ValueError, "service 2309737967"):
                roundtrip.check(lib, None, "sample", snapshot, totals)
            self.assertEqual(totals["roots"], 1)
