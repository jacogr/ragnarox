# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated history checks, independent of the pinned trace sweep."""

import tempfile
import unittest
from pathlib import Path

import roundtrip


class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Compile once in the ignored build directory."""
        build = roundtrip.verify.ROOT / "build"
        build.mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=build)
        cls.addClassCleanup(temp.cleanup)
        cls.lib = roundtrip.native(Path(temp.name))

    def test_empty_output(self):
        """The empty output root still creates a present all-zero height."""
        prior = bytes(2)
        log = bytes(1)
        block = b"\x01" + bytes(101)
        belt = b"\x01\x01" + bytes(32)
        post = block + belt
        self.assertEqual(roundtrip.reconstruct(self.lib, prior, post, log), 0)
        with self.assertRaisesRegex(ValueError, "belt"):
            roundtrip.reconstruct(self.lib, prior, block + b"\x01\x00", log)
        with self.assertRaisesRegex(ValueError, "superpeak"):
            roundtrip.reconstruct(self.lib, prior, post[:33] + b"\x01" + post[34:], log)
        with self.assertRaisesRegex(ValueError, "invalid"):
            roundtrip.reconstruct(self.lib, prior, post, log + bytes(1))

    def test_pair_order(self):
        """OpenSSL Keccak-256 of $node and the two descending service rows."""
        left = bytes(range(36, 72))
        right = bytes(range(36))
        digest = bytes.fromhex("591f451736749a065689d9787552967104584b1564202ffc5db51a34e38598fc")
        block = b"\x01" + bytes(32) + digest + bytes(37)
        post = block + b"\x01\x01" + digest
        log = b"\x02" + left + right
        self.assertEqual(roundtrip.reconstruct(self.lib, bytes(2), post, log), 2)
        with self.assertRaisesRegex(ValueError, "belt"):
            roundtrip.reconstruct(self.lib, bytes(2), post, b"\x02" + right + left)
