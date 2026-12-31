# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the inventory, target policy and raw timing validator offline."""

import hashlib
from itertools import permutations
import unittest
from unittest.mock import patch

import bench


class BenchmarkTests(unittest.TestCase):
    def test_targets(self):
        """Keep both compilers on the ordinary project target."""
        self.assertEqual(bench.targets("x86_64", "Darwin"), ([], []))
        self.assertEqual(bench.targets("x86_64", "Linux"),
                         (["-march=x86-64-v3", "-mtune=generic"], ["-C", "target-cpu=x86-64-v3"]))
        # Check both host spellings independently of the test runner.
        for arch in ("arm64", "aarch64"):
            self.assertEqual(bench.targets(arch, "Darwin"), ([], []))
            self.assertEqual(bench.targets(arch, "Linux"),
                             (["-march=armv8.2-a+sha3", "-mtune=generic"],
                              ["-C", "target-cpu=generic", "-C",
                               "target-feature=+crc,+dpb,+lor,+lse,+pan,+ras,+rdm,+sha2,+sha3,+vh"]))
        with self.assertRaises(ValueError):
            bench.targets("unknown")

    def test_inventory(self):
        """Check the empty known answer and every independent digest boundary."""
        data = bench.inventory()
        self.assertEqual(data[:32].hex(), "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")
        self.assertEqual(bench.calls(0), bench.calls(128))
        self.assertEqual(bench.calls(129), bench.calls(128) // 2)
        # Each digest precedes the complete message with no extra padding.
        for n in bench.SIZES:
            self.assertEqual(data[:32], hashlib.blake2b(data[32:32+n], digest_size=32).digest())
            data = data[32+n:]
        self.assertFalse(data)

    @patch.object(bench, "SIZES", (65536,))
    def test_samples(self):
        """Distinguish paired ratios from ratios of medians and check unit conversion."""
        self.assertCountEqual(bench.BLOCK, ["".join(p) for p in permutations("012")])
        lines = [f"65536,{offset},{i},{32},{order},{r},{b},32000"
                 for offset in (0, 1)
                 for i, order in enumerate(bench.ORDERS, 1)
                 for r, b in [((64000, 32000), (32000, 64000), (160000, 320000))[i % 3]]]
        group, other = bench.samples(lines)
        self.assertEqual(group["median_ns"]["Ragnaröx"], 2000)
        self.assertEqual(group["mib_per_second"]["Ragnaröx"], 31250)
        self.assertEqual(group["median_ragnarox_over"]["blake2b_simd"], .5)
        self.assertEqual(other["offset"], 1)
        self.assertEqual(bench.samples(lines, ("R", "B", "S"))[0]["median_ragnarox_over"]["B"], .5)
        with self.assertRaises(ValueError):
            bench.samples(lines, ("R", "B", "B"))
        # Missing or repeated rows and switched offsets must not enter the summary.
        for bad in (lines[1:], lines[:-1], lines + lines[:1], lines[::-1]):
            with self.assertRaises(ValueError):
                bench.samples(bad)
        # Independently reject incorrect pass counts, orders and zero elapsed time.
        for old, new in ((",32,", ",31,"), ("012", "120"), (",32000", ",0")):
            with self.assertRaises(ValueError):
                bench.samples([lines[0].replace(old, new), *lines[1:]])
