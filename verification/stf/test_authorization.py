# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline known answers and malformed authorization input boundaries."""

from pathlib import Path
import tempfile
import unittest

import authorization as auth


class AuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Keep the native library alive across the small synthetic cases."""
        tmp = tempfile.TemporaryDirectory(dir=auth.verify.ROOT / "build")
        cls.addClassCleanup(tmp.cleanup)
        cls.lib = auth.native(Path(tmp.name))

    def test_isolated(self):
        """One projected guarantee removes the first interleaved duplicate."""
        a, b, q = (bytes([x]) * 32 for x in (1, 2, 3))
        prior = b"\0\x03" + a + b + a
        queues = bytes(2560) + q + bytes(2528)
        data = bytes([80, 0, 0, 0, 1, 1, 0]) + a
        expected = b"\x01" + bytes(32) + b"\x03" + b + a + q
        self.assertEqual(auth.transition(self.lib, prior, queues, data, trace=False), (expected, 1))
        # Reject malformed prefix, wrong core and extra bytes in either state component.
        for short, queue, bad in ((prior, queues, data[:-1]), (prior, queues, data + b"x"),
                                  (prior, queues, data[:5] + b"\x02" + data[6:]),
                                  (prior + b"x", queues, data), (prior, queues + b"x", data)):
            with self.assertRaises(ValueError):
                auth.transition(self.lib, short, queue, bad, trace=False)

    def test_block(self):
        """Use the signed header slot and posterior queue bytes for both idle cores."""
        block = bytes(96) + b"\x51" + bytes(207)
        queues = bytearray(5120)
        queues[32] = 9
        expected = b"\x01\x09" + bytes(31) + b"\x01" + bytes(32)
        self.assertEqual(auth.transition(self.lib, bytes(2), bytes(queues), block), (expected, 0))
        # Reject incomplete and overlong blocks before accepting the projection.
        for bad in (block[:-1], block + b"x"):
            with self.assertRaises(ValueError):
                auth.transition(self.lib, bytes(2), bytes(queues), bad)


# Run only when explicitly selected outside the shared test tree.
if __name__ == "__main__":
    unittest.main()
