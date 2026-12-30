# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check projection comparison independently of the trace archive."""

from pathlib import Path
import tempfile
import unittest
from collections import Counter
from unittest.mock import patch

import statisticstrace as stats


def chapter(*rows):
    """Build two idle six-validator epochs, two cores and the given service tuples."""
    return (b"\x06" + bytes(36)) * 2 + bytes(16) + stats.traces.natural(len(rows)) + b"".join(
        service.to_bytes(4, "little") + fields + suffix for service, fields, suffix in rows)


class Comparison(unittest.TestCase):
    def test_native(self):
        """One synthetic author credit with separate exact chapter boundaries."""
        block = bytes(96) + b"\x01" + bytes(207)
        keys = b"\x06" + bytes(6 * 336)
        prior = {stats.key(13): chapter(), stats.key(10): bytes(2),
                 stats.key(11): bytes(4), stats.key(8): keys}
        expected = bytearray(chapter())
        expected[1] = 1
        with tempfile.TemporaryDirectory(dir=stats.verify.ROOT / "build") as tmp:
            lib = stats.native(Path(tmp))
            raw, counts = stats.transition(lib, block, prior, keys, keys, bytes(4))
            self.assertEqual(raw, expected)
            self.assertEqual(counts["epochs"], 0)
            # Adding a byte to any of the eight spans must break decoding.
            for index in range(8):
                args = [block, prior.copy(), keys, keys, bytes(4)]
                # Prior chapters are passed in a map, other arguments separately.
                if 1 <= index <= 4:
                    args[1][stats.key((13, 10, 11, 8)[index-1])] += bytes(1)
                # Select the block or one of the three posterior inputs.
                else:
                    args[0 if index == 0 else index-3] += bytes(1)
                with self.subTest(index=index), self.assertRaises(ValueError):
                    stats.transition(lib, *args)

    def test_validator_counts(self):
        """Require six validators in each tiny epoch even if both inputs agree."""
        valid = b"\x06" + bytes(36)
        # Supply complete records to isolate the count check from truncation.
        for n in (0, 3, 5, 7):
            malformed = bytes([n]) + bytes(6 * n)
            # Exercise each independently framed sequence.
            for epochs in (valid + malformed, malformed + valid):
                raw = epochs + bytes(17)
                with self.subTest(epochs=epochs), self.assertRaises(ValueError):
                    stats.compare(raw, raw)

    def test_partial(self):
        """Keep accumulation-only keys and suffixes separate from computed fields."""
        observed = stats.traces.natural(2**64 - 1) + bytes(7)
        projected = chapter((2**32-1, observed, bytes(3)))
        target = chapter((1, bytes(8), b"\x01\0\0"), (2**32-1, observed, b"\x02\0\0"))
        mixed, counts = stats.compare(projected, target)
        self.assertEqual(mixed, target)
        self.assertEqual(counts["computed_keys"], 1)
        self.assertEqual(counts["unsupported_keys"], 1)
        self.assertEqual(counts["unsupported_fields"], 6)
        self.assertEqual(stats.compare(chapter(), chapter())[0], chapter())

    def test_discrepancies(self):
        """Missing, divergent and extra observable service rows each fail closed."""
        row = (1, b"\x01" + bytes(7), bytes(3))
        data = chapter(row)
        # Mutate both epoch sequences and each core independently.
        for offset in (1, 38, 74, 82):
            bad = bytearray(data)
            bad[offset] = 2
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                stats.compare(data, bad)
        # Include duplicate identifiers, descending order and nonminimal counters.
        for bad in (chapter(), chapter((1, bytes(8), bytes(3))), chapter(row, (2, *row[1:])),
                    chapter(row, row), chapter((2, *row[1:]), row), data[:-1], data + bytes(1),
                    data[:-1] + b"\x80\x00"):
            with self.subTest(target=bad), self.assertRaises(ValueError):
                stats.compare(data, bad)
        with self.assertRaises(ValueError):
            stats.compare(data[:-1] + b"\x01", data)

    def test_root(self):
        """Pass a fresh map containing the mixed chapter to the trie checker."""
        post = {stats.key(i): bytes([i]) for i in (5, 8, 9)}
        target = chapter((4, bytes(8), b"\x01\0\0"))
        post[stats.key(13)] = target
        with patch.object(stats, "transition", return_value=(chapter(), Counter())), \
                patch.object(stats.verify, "rebuild") as rebuild:
            counts = stats.step((1, 2), "fixture", b"block", {}, post, b"root")
        self.assertEqual(counts["mixed_roots"], 1)
        self.assertEqual(counts["unsupported_keys"], 1)
        rebuild.assert_called_once_with(2, "fixture", (post, b"root"), verbose=False)
        mixed = rebuild.call_args.args[2][0]
        self.assertIsNot(mixed, post)
        self.assertIsNot(mixed[stats.key(13)], target)
        self.assertIs(post[stats.key(13)], target)

    def test_order(self):
        """A missing predicted key stops replay before any root comparison."""
        post = {stats.key(i): b"" for i in (5, 8, 9)}
        post[stats.key(13)] = chapter()
        data = chapter((1, bytes(8), bytes(3)))
        with patch.object(stats, "transition", return_value=(data, {})) as compute, \
                patch.object(stats.verify, "rebuild") as rebuild:
            with self.assertRaises(ValueError):
                stats.step((1, 2), "fixture", b"block", {}, post, b"root")
            compute.assert_called_once_with(1, b"block", {}, b"", b"", b"")
            rebuild.assert_not_called()


# Run focused comparisons without downloading fixtures.
if __name__ == "__main__":
    unittest.main()
