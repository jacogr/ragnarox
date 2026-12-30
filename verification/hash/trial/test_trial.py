# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Lock down trial generation and the extra paired ratio."""

import unittest
from unittest.mock import patch

import generate
import run


class Trial(unittest.TestCase):
    """The baseline owns the inventory and the common sample checks."""

    def test_schedule(self):
        """Keep all 12 rounds and the original one-shot interface."""
        source = (run.ROOT / "lib/hash/blake2b.xlls").read_text()
        variants = generate.variants(source)
        self.assertEqual(variants["fixed"].count("\t@blake2b.mix("), 96)
        self.assertEqual(variants["lanes"].count("\t@blake2b.mix("), 24)
        # Both candidates use the same compression inlining policy.
        for text in variants.values():
            self.assertEqual(text.count("i1 %last) alwaysinline {"), 1)
            self.assertTrue(text.endswith(source[source.index("; Borrow the message"):]))
        with self.assertRaises(ValueError):
            generate.variants(source + "\n")

    def test_ratios(self):
        """Distinguish a median of paired ratios from a ratio of medians."""
        rows = []
        calls = run.bench.calls(64)
        # Provide both aligned and byte-offset measurements in expected order.
        for offset in (0, 1):
            # Repeat a three-sample pattern with a paired fixed/lanes median of two.
            for i, order in enumerate(run.bench.ORDERS):
                fixed, lanes = [(2, 1), (100, 50), (3, 10)][i % 3]
                rows.append(f"64,{offset},{i + 1},{calls},{order},9,{fixed},{lanes}")
        with patch.object(run.bench, "SIZES", (64,)):
            groups = run.groups(rows)
            self.assertEqual([g["fixed_over_lanes"] for g in groups], [2, 2])
            self.assertEqual(groups[0]["current_over"]["fixed"], 3)
            with self.assertRaises(ValueError):
                run.groups(rows[:-1])


# This test suite needs no native toolchain.
if __name__ == "__main__":
    unittest.main()
