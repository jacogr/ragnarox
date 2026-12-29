# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check diagnostic records without building an interpreter."""

import subprocess
import unittest
from unittest.mock import patch

import admission


class PhaseTests(unittest.TestCase):
    def series(self, engine, change=None):
        """Simulate both streams from a single guest process."""
        calls, phases = [], []
        for i in range(admission.bench.CALLS):
            calls.append(f"{engine},case,{i},10,12")
            mapped = engine == "rx" and i < 2
            row = [i, 1, 0, 1, 0, 10, 4, 3 if mapped else 0, 2 if mapped else 0, int(mapped) * 4]
            phases.append(",".join(map(str, row)))
        if change:
            change(phases)
        process = subprocess.CompletedProcess([], 0, "\n".join(calls), "\n".join(phases))
        with patch.object(subprocess, "run", return_value=process):
            return admission.sample("driver", ".", engine, "case")

    def test_map_is_nested(self):
        """Subtract the map only from the bridge execution interval."""
        row = {engine: self.series(engine) for engine in admission.bench.ENGINES}
        for engine in row:
            for sample in row[engine]:
                sample["execute_ns"] *= 1000
                sample["map_ns"] *= 1000
        text = admission.summary({"case": [row] * 6})
        self.assertIn("7.0 / 2 | 3.0 / 2", text)
        self.assertIn("10.0 / 4 | —", text)

    def test_invalid_records(self):
        """Missing, reordered and impossible nested measurements cannot be published."""
        with self.assertRaises(ValueError):
            self.series("polkavm", lambda rows: rows.__setitem__(0, "0,1,0,1,0,10,4,9,3,0"))
        for mutate in (lambda rows: rows.pop(), lambda rows: rows.reverse(),
                       lambda rows: rows.__setitem__(0, "0,100,0,1,0,10,4,5,3,4"),
                       lambda rows: rows.__setitem__(0, "0,1,0,1,0,10,4,11,2,4"),
                       lambda rows: rows.__setitem__(0, "0,1,0,1,0,10,4,3,5,4"),
                       lambda rows: rows.__setitem__(0, "0,1,0,1,0,10,4,0,0,0")):
            with self.assertRaises(ValueError):
                self.series("rx", mutate)
