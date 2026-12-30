# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the isolated projection without a fixture checkout."""

from pathlib import Path
import tempfile
import unittest

import statisticscases as cases


class Projection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Use distinct Ed25519 keys and two idle six-validator epochs."""
        tmp = tempfile.TemporaryDirectory(dir=cases.ROOT / "build")
        cls.addClassCleanup(tmp.cleanup)
        cls.lib = cases.native(Path(tmp.name))
        cls.prior = (b"\x06" + bytes(36)) * 2
        cls.keys = bytes(4) + b"\x06" + b"".join(
            bytes(32) + bytes([i]) * 32 + bytes(272) for i in range(6))
        cls.header = b"\x01" + bytes(5)

    def test_idle(self):
        """An empty extrinsic credits only the author and consumes each field exactly."""
        data = self.header + bytes(7)
        expected = bytearray(self.prior)
        expected[1] = 1
        args = [data, self.prior, self.keys]
        self.assertEqual(cases.transition(self.lib, False, *args), expected)
        # Each span must have its own exact boundary.
        for i, original in enumerate(args):
            # Reject truncations and unconsumed bytes even in the final field.
            for bad in (original[:-1], original + bytes(1)):
                with self.subTest(field=i, length=len(bad)), self.assertRaises(ValueError):
                    cases.transition(self.lib, False, *args[:i], bad, *args[i+1:])

    def test_placeholder(self):
        """The projection succeeds only if strict guarantee decoding rejects the dummy."""
        data = (self.header + bytes(2) + b"\x01" + bytes(309) + b"\x01" + bytes(87)
                + b"\x02" + bytes(66) + b"\x01" + bytes(65) + bytes(4))
        expected = bytearray(self.prior)
        expected[1] = expected[5] = expected[11] = 1
        self.assertEqual(cases.transition(self.lib, False, data, self.prior, self.keys), expected)
        # Neither an arbitrary placeholder nor a corrected shard count belongs here.
        for index, value in ((9, 1), (9 + 68, 6), (9 + 397 + 1, 6)):
            changed = bytearray(data)
            changed[index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                cases.transition(self.lib, False, bytes(changed), self.prior, self.keys)


# Permit a focused standalone run.
if __name__ == "__main__":
    unittest.main()
