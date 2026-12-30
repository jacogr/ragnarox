# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check scheduling, provider identity and trial statistics without collecting timings."""

from itertools import pairwise, permutations
from pathlib import Path
import unittest
from unittest.mock import patch

import vector_trial as trial


class TrialTests(unittest.TestCase):
    def test_schedule(self):
        """Require complete permutations and balance positions and predecessors per block."""
        self.assertEqual(trial.LOADS, ("SV", "VS", "VS", "SV"))
        # Each launch rotates the blocks without dropping an order.
        for launch in range(4):
            orders = trial.schedule(launch)
            self.assertCountEqual(map(tuple, orders), permutations("SVOZ"))
            # Each adjacent pair must occur exactly once inside a four-round block.
            for i in range(0, 24, 4):
                block = orders[i:i + 4]
                self.assertCountEqual([p for row in block for p in pairwise(row)], permutations("SVOZ", 2))
                self.assertTrue(all(set(col) == set("SVOZ") for col in zip(*block)))

    def test_code_selection(self):
        """Require actual calls and widening inside each linked kernel."""
        scalar = "<point.joint>:\ncall <fe.mul>"
        code = ("<point.joint>:\ncall <mixed4>\ncall <mixed4>\ncall <double4>\n\n"
                "<mul4>:\nvpmuludq %ymm0\n\n<square4>:\nvpmuludq %ymm1")
        trial.check_code("scalar", scalar)
        trial.check_code("vector", code)
        # Missing calls or missing widening instructions must fail independently.
        for token in ("call <mixed4>", "call <double4>", "%ymm0", "%ymm1"):
            with self.assertRaises(ValueError):
                trial.check_code("vector", code.replace(token, "", 1))
        with self.assertRaises(ValueError):
            trial.check_code("scalar", scalar + "\n\n<double4>:")

    @staticmethod
    def series(launch):
        """Encode a complete four-way comparison in the runner's wire format."""
        return [f"example,5,{i},360,{order},720000,360000,1440000,180000"
                for i, order in enumerate(trial.schedule(launch), 1)]

    @patch.object(trial, "GROUPS", {"example": (5, "test")})
    def test_rounds(self):
        """Check raw units, ratios, control strata and malformed sample rejection."""
        lines = self.series(0)
        data = trial.samples(lines, ["example"], trial.schedule(0))["example"]
        self.assertEqual(data["median_us"], {"S": 2, "V": 1, "O": 4, "Z": 0.5})
        self.assertEqual(data["ratios"], {"VS": .5, "SZ": 4, "VZ": 2, "SO": .5, "VO": .25})
        self.assertEqual(data["controls"]["Z"]["previous_us"], dict.fromkeys("-SVO", .5))
        self.assertEqual(data["controls"]["O"]["position_us"], dict.fromkeys(range(4), 4))
        # Exercise inventory, order, record count, pass length and duration guards.
        for bad in (lines[1:], lines + lines[:1], lines[::-1],
                    [lines[0].replace(",5,", ",4,")] + lines[1:],
                    [lines[0].replace(",360,", ",359,")] + lines[1:],
                    [lines[0].replace("720000", "0")] + lines[1:]):
            with self.assertRaises(ValueError):
                trial.samples(bad, ["example"], trial.schedule(0))

    def test_stages(self):
        """Reconcile a known raw time with seven diagnostic stage costs."""
        n = trial.GROUPS["assurances-full"][0]
        lines = [f"{stage},{i},{n},{n*1000},{n*500}" for i in range(1, 13) for stage in trial.STAGES]
        self.assertEqual(trial.diagnostics(lines)["median_us"]["residual"], [-6, -3])
        # Do not silently drop a stage or accept duplicated pairs.
        for bad in (lines[:-1], lines[1:], lines + lines[:1]):
            with self.assertRaises(ValueError):
                trial.diagnostics(bad)

    @patch.object(trial, "GROUPS", {"example": (5, "test")})
    @patch.object(trial.os, "sched_getaffinity", create=True)
    def test_measure_guards(self, affinity):
        """Abort on a changed CPU or changed stream."""
        affinity.return_value = {1}
        with self.assertRaisesRegex(ValueError, "CPU"):
            trial.guard(Path("."), 0)
        affinity.return_value = {0}
        with patch.object(trial, "digest", return_value="changed"):
            with self.assertRaisesRegex(ValueError, "example"):
                trial.guard(Path("."), 0)

    @patch.object(trial, "GROUPS", {"example": (5, "test")})
    @patch.object(trial, "guard")
    def test_launches(self, _guard):
        """Require the requested provider order and offsets before retaining a run."""
        build = {"commit": "same", "libraries": {"scalar": {"exports": "10 T rx_ed25519"},
                                                  "vector": {"exports": "20 T rx_ed25519"}}}
        headers = {"S": "loaded,./scalar.so,16", "V": "loaded,./vector.so,32"}
        outputs = ["\n".join([headers[a], headers[b], "version", "flags", *self.series(i)])
                   for i, (a, b) in enumerate(trial.LOADS)]
        with patch.object(trial, "capture", side_effect=outputs), patch("builtins.print"):
            runs = trial.measure(Path("."), build, 0)
        self.assertEqual([r["load"] for r in runs], list(trial.LOADS))
        report = {"host": {"cpu": {"model name": "test"}, "pinned": 0}, "build": build,
                  "runs": runs, "diagnostics": {"median_us": {"raw": [2, 1]}}}
        self.assertIn("| example | 2.000 | 1.000 | 4.000 | 0.500 |", trial.summary(report))
        # Wrong provider, offset or reference metadata invalidates the launch.
        for old, new in (("scalar.so", "vector.so"), (",16", ",32"), ("version", "changed")):
            with patch.object(trial, "capture", return_value=outputs[0].replace(old, new)), patch("builtins.print"):
                with self.assertRaises(ValueError):
                    trial.measure(Path("."), build, 0)
