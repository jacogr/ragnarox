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
        """OpenSSL Keccak-256 of node and the two descending service rows."""
        left = bytes(range(36, 72))
        right = bytes(range(36))
        digest = bytes.fromhex("4bfe2f76bb77f65e37a2aa71bcdd97cd728e07bb52f71371d000aca31327fae6")
        block = b"\x01" + bytes(32) + digest + bytes(37)
        post = block + b"\x01\x01" + digest
        log = b"\x02" + left + right
        self.assertEqual(roundtrip.reconstruct(self.lib, bytes(2), post, log), 2)
        with self.assertRaisesRegex(ValueError, "belt"):
            roundtrip.reconstruct(self.lib, bytes(2), post, b"\x02" + right + left)

    def test_multiple_peaks(self):
        """OpenSSL Keccak-256 of peak, zero and the height-one digest in order."""
        zero = bytes(32)
        pair = bytes.fromhex("ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5")
        folded = bytes.fromhex("675f9e53123c83ddcdb2c1f5231f13646378aefc83837a4571d052ac80014837")
        prior = b"\x00\x02\x00\x01" + pair
        belt = b"\x02\x01" + zero + b"\x01" + pair
        post = b"\x01" + zero + folded + bytes(37) + belt
        self.assertEqual(roundtrip.reconstruct(self.lib, prior, post, bytes(1)), 0)
