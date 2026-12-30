# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise isolated projection, error handling and statistics without external data."""

import hashlib
from pathlib import Path
import tempfile
import unittest

import preimages_cases as cases
import roundtrip
import verify


class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Create a dedicated library with the fixture-only entry point."""
        tmp = tempfile.TemporaryDirectory(dir=verify.ROOT / "build")
        cls.addClassCleanup(tmp.cleanup)
        cls.lib = cases.native(Path(tmp.name))

    def test_outcomes(self):
        """One solicited item changes two rows and contributes once to statistics."""
        service = bytes(4)
        digest = hashlib.blake2b(b"abc", digest_size=32).digest()
        account = b"\xff" + bytes(30)
        request = roundtrip.record_key(service, 3, digest)
        key = roundtrip.record_key(service, 0xfffffffe, digest)
        prior = {account: b"", request: bytes(1)}
        pair = service + b"\x03abc"
        slot = b"\x09" + bytes(3)
        wire = b"\x01" + pair + slot
        target = {account: b"", request: b"\x01" + slot, key: b"abc"}
        stats = b"\x01" + service + b"\x01\x03" + bytes(9)
        self.assertEqual(cases.run(self.lib, wire, prior), (-1, target, stats))
        duplicate = b"\x02" + pair * 2 + slot
        self.assertEqual(cases.run(self.lib, duplicate, prior), (1, prior, bytes(1)))
        self.assertEqual(cases.run(self.lib, wire, target), (0, target, bytes(1)))
        # Structural errors must never count as a protocol rejection.
        for bad in (wire[:-1], wire + bytes(1)):
            with self.assertRaises(ValueError):
                cases.run(self.lib, bad, prior)

    def test_envelope(self):
        """Bind both state spans and the outcome to the original bytes."""
        state = {"accounts": [], "statistics": []}
        source = {"input": {"preimages": [], "slot": 0}, "pre_state": state,
                  "output": {"ok": None}, "post_state": state}
        self.assertEqual(cases.frame(bytes(10), source), (bytes(5), {}, -1, {}, bytes(1)))
        # Detect extra, missing or altered envelope bytes.
        for bad in (bytes(9), bytes(11), bytes(7) + b"\x01" + bytes(2)):
            with self.assertRaises(ValueError):
                cases.frame(bad, source)
        self.assertEqual(cases.natural(512), b"\x82\x00")


# Run independently of the pinned profiles.
if __name__ == "__main__":
    unittest.main()
