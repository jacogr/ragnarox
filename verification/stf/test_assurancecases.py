# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise exact isolated input framing without external vectors."""

from pathlib import Path
import tempfile
import unittest

import assurancecases as cases


class Admission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Use two idle cores and independent prior and posterior contexts."""
        tmp = tempfile.TemporaryDirectory(dir=cases.verify.ROOT / "build")
        cls.addClassCleanup(tmp.cleanup)
        cls.lib = cases.native(Path(tmp.name))
        keys = b"\x06" + bytes(6 * 336)
        cls.values = [bytes(1), bytes(36), bytes(2), keys, keys]

    def test_idle(self):
        """An empty batch preserves the two idle positions."""
        self.assertEqual(cases.transition(self.lib, False, self.values), bytes(4))
        # A short writer is an adapter error even for a well-formed idle block.
        with self.assertRaises(ValueError):
            cases.transition(self.lib, False, self.values, capacity=3)

    def test_malformed(self):
        """Truncations and unconsumed suffixes cannot pass as rejected cases."""
        # Each span must be consumed by its own reader.
        for index, value in enumerate(self.values):
            # Reject data loss as well as additions.
            for bad in (value[:-1], value + bytes(1)):
                values = self.values.copy()
                values[index] = bad
                with self.subTest(index=index, size=len(bad)), self.assertRaises(ValueError):
                    cases.transition(self.lib, False, values)

    def test_admission(self):
        """Invalid voter indices reach admission while padding errors fail framing."""
        values = self.values.copy()
        values[0] = b"\x01\0\x06" + bytes(65)
        self.assertIsNone(cases.transition(self.lib, False, values))
        values[0] = b"\x01\x04\x06" + bytes(65)
        with self.assertRaises(ValueError):
            cases.transition(self.lib, False, values)


# Permit a standalone fixture-free run.
if __name__ == "__main__":
    unittest.main()
