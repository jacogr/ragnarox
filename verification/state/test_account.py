# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated account and opaque record checks without external data."""

from collections import Counter
import hashlib
import tempfile
import unittest
from pathlib import Path

import roundtrip


class AccountTests(unittest.TestCase):
    def test_account_shape(self):
        """Hash a generated tiny state with one account and two opaque records."""
        build = roundtrip.verify.ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=build) as temp:
            lib = roundtrip.native(Path(temp))
            key = bytes.fromhex("ffef00cd00ab0089") + bytes(23)
            # Empty collections, six validators and two cores give these tiny widths.
            sizes = (2, 5120, 2, 2547, 4, 128, 2017, 2017, 2017, 2, 4, 21, 91, 12, 12, 1)
            values = [bytearray(n) for n in sizes]
            # Set the pending, archived, current, previous and activity validator counts.
            for chapter in (4, 7, 8, 9, 13):
                values[chapter - 1][0] = 6
            values[3][2161] = 1  # Fallback keys.
            values[12][37] = 6  # Previous validator statistics.
            entries = {bytes([i]) + bytes(30): bytes(value)
                       for i, value in enumerate(values, 1)}
            entries[key] = bytes(105)
            entries[key[:-1] + b"\x01"] = b""
            entries[b"\xff\x00\x01" + bytes(28)] = b"opaque"
            totals = Counter()
            # Independent hashlib.blake2b digest_size=32 with MSB-first partitions,
            # 64-byte leaf encodings and a cleared high bit on each left child.
            expected = bytes.fromhex("e3d9e3c9cdd2169b1a9b2588c35035e046986f50c6b51954df4b18144387f8ed")
            snapshot = entries, expected
            roundtrip.check(lib, "sample", snapshot, totals)
            self.assertEqual(totals, dict(chapters=16, accounts=1, preimages=0, requests=0, passthrough=2, roots=1))
            entries[key] = bytes(104)
            with self.assertRaisesRegex(ValueError, "service 2309737967"):
                roundtrip.check(lib, "sample", snapshot, totals)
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
