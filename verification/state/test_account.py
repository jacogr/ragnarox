# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated account and opaque record checks without external data."""

from collections import Counter
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import roundtrip


class AccountTests(unittest.TestCase):
    @patch("roundtrip.CHAPTERS", (1, 2, 3, 16))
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
            self.assertEqual(totals, dict(chapters=4, accounts=1, preimages=0, requests=0, passthrough=2, roots=1))
            rebuild.assert_called_once_with(None, "sample", snapshot, verbose=False)
            entries[key] = bytes(104)
            with self.assertRaisesRegex(ValueError, "service 2309737967"):
                roundtrip.check(lib, None, "sample", snapshot, totals)
            self.assertEqual(totals["roots"], 1)

    def test_known_records(self):
        """Recognize empty preimages but reject missing or malformed request rows."""
        build = roundtrip.verify.ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as temp:
            lib = roundtrip.native(Path(temp))
            service = bytes.fromhex("ff1234ab")
            digest = hashlib.blake2b(b"", digest_size=32).digest()
            preimage = roundtrip.record_key(service, 0xfffffffe, digest)
            request = roundtrip.record_key(service, 0, digest)
            entries = {preimage: b""}
            with self.assertRaisesRegex(ValueError, "missing request"):
                roundtrip.records(lib, "sample", entries, {})
            entries[request] = b"\x00\x00"
            with self.assertRaisesRegex(ValueError, "mapping mismatch"):
                roundtrip.records(lib, "sample", entries, {})
            entries[request] = b"\x01\x01\x00\x00\x00"
            result = {}
            self.assertEqual(roundtrip.records(lib, "sample", entries, result), (1, 1))
            self.assertEqual(result, entries)
