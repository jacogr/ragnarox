# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated recent-history inputs, independent of the pinned fixtures."""

import hashlib
from pathlib import Path
import tempfile
import unittest

import history


class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Share only the compiled library across these generated cases."""
        directory = tempfile.TemporaryDirectory(dir=history.examples.ROOT / "build")
        cls.addClassCleanup(directory.cleanup)
        cls.lib = history.native(Path(directory.name))

    def test_signed_block(self):
        """A seal change affects the new header hash, including on an empty prior."""
        header = bytes(296) + b"\x7f"
        actual = history.transition(self.lib, bytes(2), header + bytes(7), bytes(1))
        digest = hashlib.blake2b(header, digest_size=32).digest()
        expected = b"\x01" + digest + bytes(69) + b"\x01\x01" + bytes(32)
        self.assertEqual(actual, (expected, False, False, 0))

    def test_exact_spans(self):
        """Reject suffixes and truncation in each independently framed field."""
        inputs = [bytes(2), bytes(304), bytes(1)]
        # Corrupt one span at a time, keeping both other arguments valid.
        for index, value in enumerate(inputs):
            # Neither a missing byte nor an extra zero is canonical.
            for bad in (value[:-1], value + bytes(1)):
                modified = inputs.copy()
                modified[index] = bad
                with self.assertRaises(ValueError):
                    history.transition(self.lib, *modified)

    def test_isolated(self):
        """Use a supplied nonzero root and require strictly increasing keys."""
        digest = bytes(range(32))
        prefix = bytes(64) + digest + bytes(4)
        pair = bytes(64)
        later = b"\x80" + bytes(63)
        good = prefix + b"\x02" + pair + later
        expected = b"\x01" + bytes(32) + digest + bytes(36) + good[100:] + b"\x01\x01" + digest
        # The same two keys are valid in both configurations.
        for mode in (0, 1):
            self.assertEqual(history.compute(self.lib, mode, bytes(2), good, b""), (expected, 2))
            # Include duplicate and reversed keys alongside invalid lengths.
            for bad in (good[:-1], good + bytes(1), good[:101] + pair * 2, good[:101] + later + pair):
                with self.assertRaises(ValueError):
                    history.compute(self.lib, mode, bytes(2), bad, b"")


# Allow direct execution outside the shared test tree.
if __name__ == "__main__":
    unittest.main()
