# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify the paired map experiment without building a guest."""

import unittest
from unittest.mock import patch

import bench
import guests
import lazy_map as maps


class MapComparisonTests(unittest.TestCase):
    def setUp(self):
        """Build two mock series with known ratios and conspicuously slow warmups."""
        def sample(args, **kwargs):
            """Emit the checked bridge row format for one simulated process."""
            driver, mode, engine, case = args
            self.assertEqual((mode, engine), ("sample", "rx"))
            factor = 2 if driver.name.startswith("lazy-") else 1
            ns = [1000, 2000, 99000, 99000] + [3000] * 10
            return "\n".join(f"rx,{case},{i},0,{t * factor}" for i, t in enumerate(ns))

        builds = {}
        for arm in maps.ARMS:
            flags = [maps.FLAG] if arm == "lazy" else []
            compiler = dict(xllc=flags + [maps.FUSION, maps.TAIL], clang=["clang"], version="test")
            builds[arm] = {s: dict(compiler=compiler, object=arm, binary=arm) for s, _ in maps.DRIVERS}
        cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
        with patch("subprocess.check_output", side_effect=sample) as calls:
            self.data = dict(schema=bench.SCHEMA, windows=bench.INDICES, cpu="test", arch="x86_64",
                             revision="test", builds=builds, fixture=maps.digest(bench.FIXTURE),
                             fixtures=dict.fromkeys(guests.CASES, "test"),
                             micro=maps.series("perf", cases, None),
                             guests=maps.series("guest", guests.CASES, None))
        self.calls = [call.args[0] for call in calls.call_args_list]

    def test_schedule_and_windows(self):
        """Check paired launch order, medians and exclusion of warmups."""
        self.assertEqual(len(self.calls), 264)
        for i in range(0, len(self.calls), 2):
            a, b = self.calls[i:i + 2]
            self.assertEqual(a[1:], b[1:])
            first = ("default", "lazy")[(i // 22) % 2]
            self.assertEqual(a[0].name.split("-")[0], first)
            self.assertNotEqual(a[0], b[0])
        text = maps.summary(self.data)
        self.assertEqual(text.count("1.000 → 2.000 (2.000×)"), 22)
        self.assertEqual(text.count("2.000 → 4.000 (2.000×)"), 22)
        self.assertEqual(text.count("3.000 → 6.000 (2.000×)"), 22)

    def test_bad_order(self):
        """Reject a repeated launch order even if the schedule metadata is correct."""
        group = self.data["guests"]
        group["rounds"][1] = group["rounds"][0]
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_stale_binary(self):
        """Catch a driver copied before the candidate link completed."""
        self.data["builds"]["lazy"]["guest"]["binary"] = "default"
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_missing_define(self):
        """Require the opt-in flag on both candidate bridges."""
        self.data["builds"]["lazy"]["perf"]["compiler"]["xllc"].remove(maps.FLAG)
        with self.assertRaises(ValueError):
            maps.summary(self.data)
