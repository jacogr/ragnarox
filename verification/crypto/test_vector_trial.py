# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the trial schedule and statistics without executing timed code."""

from pathlib import Path
import unittest
from unittest.mock import patch

import bench
import vector_trial as trial


class TrialTests(unittest.TestCase):
    def series(self):
        """Create eight complete runs with alternating pair order and known drift."""
        runs = []
        # Vary baseline across pairs to detect accidental comparisons of unrelated runs.
        for index, name in enumerate(("scalar", "vector", "vector", "scalar",
                                      "vector", "scalar", "scalar", "vector")):
            scale = index // 2 + 1
            times = (2, 6, 8) if name == "scalar" else (1, 6, 10)
            fields = ",".join(str(t * scale * 360000) for t in times)
            lines = [f"example,5,{i},360,{bench.ORDERS[i % 6]},{fields}" for i in range(1, 13)]
            runs.append({"build": name, "groups": bench.samples(lines)})
        return runs

    @patch.object(bench, "GROUPS", {"example": (5, "test")})
    @patch.object(trial, "GROUPS", {"example": (5, "test")})
    def test_pairs(self):
        """Preserve pair direction, absolute units and independent control drift."""
        runs = self.series()
        data = trial.compare(runs)["example"]
        self.assertEqual(data["median_us"]["scalar"][bench.ARMS[0]], 5)
        self.assertEqual(data["median_us"]["vector"][bench.ARMS[0]], 2.5)
        ratios = dict(zip(bench.ARMS, (0.5, 1, 1.25)))
        self.assertEqual(data["pairs"], [ratios] * 4)
        self.assertEqual(data["median_ratio"], ratios)
        # Reject truncated or reordered executions even when individual runs are valid.
        for bad in (runs[:-1], runs[1:] + runs[:1]):
            with self.assertRaises(ValueError):
                trial.compare(bad)

    @patch.object(trial, "GROUPS", {"example": (5, "test")})
    @patch.object(trial.os, "sched_getaffinity", create=True)
    @patch.object(trial, "capture")
    def test_measure_guards(self, capture, affinity):
        """Abort before running a binary on a changed CPU or changed stream."""
        affinity.return_value = {1}
        with self.assertRaisesRegex(ValueError, "CPU"):
            trial.measure(Path("."), {}, 0)
        affinity.return_value = {0}
        with patch.object(trial, "digest", return_value="changed"):
            with self.assertRaisesRegex(ValueError, "example"):
                trial.measure(Path("."), {}, 0)
        capture.assert_not_called()

    def test_code_selection(self):
        """Reject missing packed arithmetic and vector helpers in the baseline."""
        code = "<double4>:\n<mixed4>:\nvpmuludq %ymm0"
        trial.check_code("scalar", "<point.joint>:")
        trial.check_code("vector", code)
        with self.assertRaises(ValueError):
            trial.check_code("scalar", code)
        # Each expected code-generation marker must be present.
        for marker in code.split():
            with self.assertRaises(ValueError):
                trial.check_code("vector", code.replace(marker, ""))

    @patch.object(bench, "GROUPS", {"example": (5, "test")})
    @patch.object(trial, "GROUPS", {"example": (5, "test")})
    @patch.object(trial.os, "sched_getaffinity", return_value={0}, create=True)
    @patch.object(trial, "digest", return_value="test")
    def test_run_sequence(self, _digest, _affinity):
        """Exercise all eight executions, output formatting and reference checks."""
        lines = [f"example,5,{i},360,{bench.ORDERS[i % 6]},720000,360000,1440000"
                 for i in range(1, 13)]
        output = "\n".join(["version", "flags", *lines])
        builds = {name: {"commit": "same"} for name in trial.ORDER}
        with patch.object(trial, "capture", return_value=output) as capture, patch("builtins.print"):
            runs = trial.measure(Path("."), builds, 0)
        self.assertEqual([call.args[0].parts[0] for call in capture.call_args_list], list(trial.ORDER))
        report = {"host": {"cpu": {"model name": "test"}, "pinned": 0},
                  "builds": builds, "comparison": trial.compare(runs)}
        self.assertIn("| example | 2.000 | 2.000 | 1.000 | 1.000 | 4.000 | 4.000 |", trial.summary(report))
        with patch.object(trial, "capture", side_effect=[output, "changed" + output]), patch("builtins.print"):
            with self.assertRaisesRegex(ValueError, "OpenSSL"):
                trial.measure(Path("."), builds, 0)
