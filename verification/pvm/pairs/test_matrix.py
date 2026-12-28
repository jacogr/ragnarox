# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the diagnostic and matched report gates without running benchmarks."""

from copy import deepcopy
import unittest

import pair_matrix as matrix


class MatrixTests(unittest.TestCase):
    def test_probe(self):
        """Cold publication, handler retries and first reuse are separate."""
        lines = ["tiny,0,9,2,27", "tiny,1,8,0,0"]
        self.assertEqual(matrix.parse(lines, ["tiny"])["tiny"][0]["prepare_ns"], 27)
        # Exercise truncation, reordering, warm publication and missing dispatches.
        for broken in (lines[:1], lines[::-1], [lines[0], "tiny,1,8,1,9"], ["tiny,0,0,2,1", lines[1]]):
            with self.assertRaises(ValueError):
                matrix.parse(broken, ["tiny"])

    def test_matrix(self):
        """Reject mixed controls, stale links and incomplete mirrored passes."""
        cases = [line.split()[0] for line in matrix.bench.FIXTURE.read_text().splitlines()
                 if not line.startswith("#")]
        guests = matrix.guests

        def rounds(names, count):
            """Use distinct first-call and reuse values in each process."""
            row = {e: {n: [dict(wall_ns=1000)] + [dict(wall_ns=2000)] * 12 for n in names}
                   for e in ("rx", "polkavm")}
            return [row] * count

        sizes = {k: dict(handlers={}, object_text=1, linked_text=2) for k, _ in matrix.BRIDGES}
        data = dict(revision="current", arch="aarch64", cpu="test", compiler="test", cargo="test",
                    rust="test", dirty=False, optimization="O3", rx_mode="gas-only", rx_attempt_limits=None,
                    polkavm_mode="gas-only", polkavm=matrix.POLKAVM, rustc_flags={"polkavm": "test"},
                    lock=matrix.linked.digest(matrix.bench.HERE / "reference/Cargo.lock"),
                    fixture=matrix.linked.digest(matrix.bench.FIXTURE), cases=cases, rounds=rounds(cases, 12),
                    guests=dict(assets={**guests.BLOBS, **guests.DOOM}, cases=guests.CASES,
                                rounds=rounds(guests.CASES, 2)), size=sizes,
                    bridges={k: dict(version="clang") for k in sizes},
                    diagnostics={n: matrix.parse([f"{n},0,3,1,9", f"{n},1,2,0,0"], [n])[n]
                                 for n in cases + guests.CASES})
        arms = {k: dict(deepcopy(data), variant=k, interpreter_revision="current") for k in matrix.ARMS}
        arms["baseline"]["interpreter_revision"] = matrix.BASE
        # Identical counts across the full suite must flag a missing opt-in.
        with self.assertRaisesRegex(ValueError, "no observed"):
            matrix.summary(arms, "gas-only")
        pairs = arms["pairs"]
        pairs["diagnostics"][cases[0]][0]["dispatches"] -= 1
        report = matrix.summary(arms, "gas-only")
        self.assertEqual(report.count("| Cold | 1.000 |"), 22)
        self.assertEqual(report.count("| Reuse | 2.000 |"), 22)
        # Change one input at a time to isolate each comparison guard.
        for key in ("cpu", "interpreter_revision", "lock", "fixture", "target", "variant"):
            with self.assertRaises(ValueError):
                matrix.validate(dict(arms, pairs=dict(pairs, **{key: "changed"})), "gas-only")
        # The second compiled pass is mandatory even with complete synthetic rounds.
        pairs["guests"]["rounds"].pop()
        with self.assertRaises(ValueError):
            matrix.validate(arms, "gas-only")
