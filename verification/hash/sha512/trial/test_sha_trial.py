# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline safeguards for the generated compression trial and its paired results."""

from itertools import pairwise, permutations
import unittest
from unittest.mock import patch

import generate
import run


class TrialTests(unittest.TestCase):
    def test_generation(self):
        """Keep the original control exact and restrict optional instructions to ARM."""
        source = (run.bench.ROOT / "lib/hash/sha512.xlls").read_text()
        self.assertEqual(generate.variant(source, "current"), source)
        portable = generate.variant(source, "portable")
        self.assertNotIn("llvm.aarch64", portable)
        self.assertEqual(portable.count("\t@round("), 32)
        arm = generate.variant(source, "arm")
        self.assertEqual(arm.count('"target-features"="+sha3"'), 1)
        self.assertEqual(arm.count("\t@pairround("), 16)
        with self.assertRaises(ValueError):
            generate.variant(source + "\n", "arm")
        with self.assertRaises(ValueError):
            generate.variant(source, "invalid")

    def test_opcodes(self):
        """Reject a missing hardware operation or leakage into the control."""
        asm = " sha512h q0\n sha512h2 q1\n sha512su0 v2\n sha512su1 v3"
        self.assertEqual(sum(run.instructions("arm", asm).values()), 4)
        with self.assertRaises(ValueError):
            run.instructions("arm", asm.splitlines()[0])
        with self.assertRaises(ValueError):
            run.instructions("portable", asm)

    def test_orders(self):
        """Each arm occupies each position and follows every other arm twice."""
        # Cover the generic and hardware-enabled schedules independently.
        for count in (4, 5):
            orders = run.schedule(count)
            ids = list(map(str, range(count)))
            # Every row must be a complete permutation.
            for row in orders:
                self.assertCountEqual(row, ids)
            # Balance ordinal position and immediate predecessor effects.
            for col in zip(*orders):
                self.assertCountEqual(col, ids * 2)
            self.assertCountEqual([p for row in orders for p in pairwise(row)],
                                  list(permutations(ids, 2)) * 2)

    @patch.object(run.sha, "SIZES", (1, 64))
    def test_rows(self):
        """Validate both shapes and reject any unmatched or extra samples."""
        # Model both directions with and without the hardware arm.
        for count, reverse in ((4, False), (5, True)):
            arms = "ABCDE"[:count]
            step = -1 if reverse else 1
            cases = [(1, 0), (1, 1), (64, 0), (64, 1)][::step]
            orders = run.schedule(count)[::step]
            lines = [f"{shape},{n},{offset},{index},16384,{order}," + ",".join(["100", "200"] + ["400"]*(count-2))
                     for n, offset in cases for shape in ((1, 3) if n == 64 else (1,))
                     for index, order in enumerate(orders, 1)]
            groups = run.samples(lines, arms, reverse)
            self.assertEqual(len(groups), 6)
            self.assertEqual(groups["3/64/1"]["ratios"]["B/A"], 2)
            # Reject truncation, duplication, zero times and a wrong pass count.
            for bad in (lines[:-1], lines + lines[:1], [lines[0].replace(",100,", ",0,"), *lines[1:]],
                        [lines[0].replace("16384", "16383"), *lines[1:]]):
                with self.assertRaises(ValueError):
                    run.samples(bad, arms, reverse)


# Keep this test inventory separate from native timings.
if __name__ == "__main__":
    unittest.main()
