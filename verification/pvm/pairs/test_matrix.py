# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the diagnostic and matched report gates without running benchmarks."""

from copy import deepcopy
from pathlib import Path
import unittest
from unittest.mock import call, patch

import pair_matrix as matrix


class MatrixTests(unittest.TestCase):
    def test_probe(self):
        """Cold publication, handler retries and first reuse are separate."""
        lines = ["tiny,0,9,2,27,2,1,3", "tiny,1,8,0,0,2,1,3"]
        self.assertEqual(matrix.parse(lines, ["tiny"])["tiny"][0]["prepare_ns"], 27)
        # Reject malformed streams and impossible handler or load counts.
        for broken in (lines[:1], lines[::-1], [lines[0], "tiny,1,8,1,9,0,0,0"],
                       ["tiny,0,0,2,1,0,0,0", lines[1]], ["tiny,0,1,2,1,1,1,1", lines[1]],
                       ["tiny,0,3,2,1,1,1,0", lines[1]], ["tiny,0,3,2,1,1,1,3", lines[1]]):
            with self.assertRaises(ValueError):
                matrix.parse(broken, ["tiny"])

    def test_mirror(self):
        """Both saved binaries must use the ordinary series runner in reverse."""
        folder = Path("variant")
        digest = "a" * 64
        guests = matrix.guests.CASES
        data = dict(drivers={}, cases=["tiny"], rounds=[1], order=[["rx", "polkavm"]],
                    size={stem: dict(binary_sha256=digest) for stem, _ in matrix.BRIDGES},
                    guests=dict(cases=guests, fixtures=dict.fromkeys(guests, digest),
                                rounds=[3], order=[["rx", "polkavm"]]))
        back = [["polkavm", "rx"]]
        with (patch.object(matrix, "drivers", return_value={}),
              patch.object(matrix.linked, "digest", return_value=digest),
              patch.object(matrix.bench, "series") as series):
            series.side_effect = [dict(rounds=[2], order=back), dict(rounds=[4], order=back)]
            matrix.mirror(folder, data)
            self.assertEqual(series.call_args_list, [
                call(folder / "perf", ["tiny"], cwd=None, reverse=True),
                call(folder / "guest-driver", guests, cwd=folder / "guests", reverse=True)])
            self.assertEqual(data["rounds"], [1, 2])
            self.assertEqual(data["guests"]["rounds"], [3, 4])
            self.assertEqual(data["order"], [["rx", "polkavm"], *back])
            self.assertEqual(data["guests"]["order"], data["order"])
            # Refuse a changed fixture before launching either engine.
            data["guests"]["fixtures"][guests[0]] = "b" * 64
            with self.assertRaisesRegex(ValueError, "changed between passes"):
                matrix.mirror(folder, data)
            self.assertEqual(series.call_count, 2)

    def test_matrix(self):
        """Reject mixed controls, stale links and incomplete mirrored passes."""
        cases = [line.split()[0] for line in matrix.bench.FIXTURE.read_text().splitlines()
                 if not line.startswith("#")]
        guests = matrix.guests

        def series(names):
            """Keep warmups and both ends of the reuse window distinguishable."""
            order = [["rx", "polkavm"], ["polkavm", "rx"]] * 3
            order += order[::-1]
            times = [1000, 2000, 90000, 90000] + list(range(3000, 13000, 1000))
            samples = [dict(wall_ns=t, cpu_ns=0) for t in times]
            rounds = [{e: {n: samples for n in names} for e in engines} for engines in order]
            return dict(rounds=rounds, order=order)

        sizes = {k: dict(handlers={}, object_text=1, linked_text=2) for k, _ in matrix.BRIDGES}
        data = dict(dispatch="musttail", revision="current", arch="aarch64", cpu="test", compiler="test", cargo="test",
                    rust="test", dirty=False, optimization="O3", schema=matrix.bench.SCHEMA,
                    windows=matrix.bench.INDICES, target=matrix.bench.target_info(matrix.bench.ARM_TARGET),
                    polkavm=matrix.POLKAVM, rustc_flags={"polkavm": "test"},
                    lock=matrix.linked.digest(matrix.bench.HERE / "reference/Cargo.lock"),
                    fixture=matrix.linked.digest(matrix.bench.FIXTURE), cases=cases, **series(cases),
                    drivers=matrix.drivers(matrix.bench.HERE),
                    guests=dict(assets={**guests.BLOBS, **guests.DOOM}, cases=guests.CASES,
                                fixtures=dict.fromkeys(guests.CASES, "a" * 64), **series(guests.CASES)), size=sizes,
                    bridges={k: dict(version="clang") for k in sizes},
                    diagnostics={n: matrix.parse([f"{n},0,5,1,9,0,0,0", f"{n},1,4,0,0,0,0,0"], [n])[n]
                                 for n in cases + guests.CASES})
        arms = {k: dict(deepcopy(data), variant=k, pvm_fusion=k == "pairs", interpreter_revision="current") for k in matrix.ARMS}
        arms["baseline"]["interpreter_revision"] = matrix.BASE
        arms["baseline"]["dispatch"] = "shared loop"
        # Identical counts across the full suite must flag a missing fusion build.
        with self.assertRaisesRegex(ValueError, "no observed"):
            matrix.summary(arms)
        pairs = arms["pairs"]
        cold, warm = pairs["diagnostics"][cases[0]]
        cold.update(dispatches=3, triples=1, loads=1)
        warm.update(dispatches=3, pairs=1)
        # One triple saves two outer calls even with an internal load transfer.
        cold["dispatches"] += 1
        with self.assertRaisesRegex(ValueError, "handler widths"):
            matrix.summary(arms)
        cold["dispatches"] -= 1
        # Both controls must remain unfused.
        control = arms["current"]["diagnostics"][cases[0]][0]
        control["pairs"] = 1
        with self.assertRaisesRegex(ValueError, "unfused control"):
            matrix.summary(arms)
        control["pairs"] = 0
        report = matrix.summary(arms)
        self.assertIn("| 0 / 1 | 1 | 2 | 4 / 4 / 3 | 1 / 0 | 0 | 1 |", report)
        self.assertEqual(report.count("| Process-first | 1.000 |"), 22)
        self.assertEqual(report.count("| Fresh admission | 2.000 |"), 22)
        self.assertEqual(report.count("| Reused | 7.500 |"), 22)
        # Never attribute the historical dispatch path to a current arm or vice versa.
        for arm, wrong in (("baseline", "musttail"), ("current", "shared loop")):
            with self.assertRaisesRegex(ValueError, "unexpected dispatch"):
                matrix.validate({**arms, arm: dict(arms[arm], dispatch=wrong)})
        # Change one input at a time to isolate each comparison guard.
        for key in ("drivers", "dispatch", "pvm_fusion", "schema", "windows", "cpu", "interpreter_revision",
                    "lock", "fixture", "target", "variant"):
            with self.assertRaises(ValueError):
                matrix.validate(dict(arms, pairs=dict(pairs, **{key: "changed"})))
        # Each group needs the opposite first engine in the return pass.
        for group in (pairs, pairs["guests"]):
            original = group["order"]
            group["order"] = original[:6] * 2
            with self.assertRaises(ValueError):
                matrix.validate(arms)
            group["order"] = original
            # A legacy thirteen-call series must never enter the three windows.
            row = group["rounds"][-1]["rx"]
            key = group["cases"][0]
            row[key] = row[key][:-1]
            with self.assertRaises(ValueError):
                matrix.validate(arms)
            row[key] = group["rounds"][0]["rx"][key]
        # An independently valid hash must still match the controls.
        fixtures = pairs["guests"]["fixtures"]
        fixtures[guests.CASES[0]] = "b" * 64
        with self.assertRaisesRegex(ValueError, "different guest fixtures"):
            matrix.validate(arms)
        fixtures[guests.CASES[0]] = "a" * 64
        # The second compiled pass is mandatory even with complete synthetic rounds.
        pairs["guests"]["rounds"].pop()
        with self.assertRaises(ValueError):
            matrix.validate(arms)
