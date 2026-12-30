# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated signed-block projections without external trace dependencies."""

import hashlib
from pathlib import Path
import tempfile
import unittest

import preimages


class PreimageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Compile once in disposable build storage."""
        tmp = tempfile.TemporaryDirectory(dir=preimages.verify.ROOT / "build")
        cls.addClassCleanup(tmp.cleanup)
        cls.lib = preimages.native(Path(tmp.name))

    def test_exact_input(self):
        """No records should be predicted for an empty batch."""
        self.assertEqual(preimages.transition(self.lib, {}, bytes(304)), ({}, 0))
        # Neither truncation nor an extra zero belongs to the signed block.
        for size in (303, 305):
            with self.assertRaisesRegex(ValueError, "signed block"):
                preimages.transition(self.lib, {}, bytes(size))

    def test_signed_submission(self):
        """Preserve zero-length and embedded-zero blobs through the native ABI."""
        service = bytes(4)
        account = b"\xff" + bytes(30)
        # Compare header slot, request length and both native record keys.
        for blob in (b"", b"a\x00b"):
            header = bytes(96) + b"\x2a" + bytes(200)
            wire = header + b"\x00\x01" + service + bytes([len(blob)]) + blob + bytes(5)
            digest = hashlib.blake2b(blob, digest_size=32).digest()
            request = preimages.roundtrip.record_key(service, len(blob), digest)
            key = preimages.roundtrip.record_key(service, 0xfffffffe, digest)
            prior = {account: bytes(105), request: bytes(1)}
            expected = {key: blob, request: b"\x01\x2a\x00\x00\x00"}
            self.assertEqual(preimages.transition(self.lib, prior, wire), (expected, 1))
            self.assertEqual(prior[request], bytes(1))
            # Both absence and a present prior blob preclude admission.
            for bad in ({account: bytes(105)}, prior | {key: blob}):
                with self.assertRaisesRegex(ValueError, "admission"):
                    preimages.transition(self.lib, bad, wire)


# Run independently of the shared xllc tests.
if __name__ == "__main__":
    unittest.main()
