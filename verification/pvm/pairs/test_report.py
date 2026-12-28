# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Small hand-counted examples for the census, independent of the measured suite."""

import unittest

from . import report


class CensusTests(unittest.TestCase):
    def test_overlap_and_boundary(self):
        """A longer chain cannot claim its middle operation twice."""
        # Literal, two dependent adds, fallthrough, independent add and trap.
        rows = [(0, 1, 51, 1, 0, 0, 0, 7, 0), (1, 2, 131, 2, 1, 0, 0, 7, 7),
                (2, 3, 149, 2, 2, 0, 0, 7, 7), (3, 4, 1, 0, 0, 0, 1, 7, 7),
                (4, 5, 131, 3, 2, 0, 0, 7, 0), (5, 6, 0, 0, 0, 0, 1, 7, 7)]
        header = ["chain", "14", "0", "0000063383950183003f"]
        _, case = report.analyze(header, rows, ["constant+add", "add+add"])
        self.assertEqual(case["families"]["joint"], {"packed": 1, "saved": 7})
        self.assertEqual(case["conflicts"], {"constant+add / add+add": 1})
        self.assertEqual(case["pairs"]["131+149"]["waw"], 1)
        self.assertEqual(case["pairs"]["51+131"]["first_live"], 1)
        self.assertNotIn("1+131", case["pairs"])
        # A dispatch edge across the debit cannot appear in this trace.
        rows[4] = (*rows[4][:-1], 7)
        with self.assertRaises(ValueError):
            report.analyze(header, rows, [])

    def test_effects(self):
        """Include retained destinations and conditional aliases in both tables."""
        self.assertEqual(report.effects(147, 1, 2, 0), (6, 2))
        self.assertEqual(report.effects(219, 1, 2, 3), (14, 8))
        self.assertEqual(report.effects(130, 1, 1, 0), (2, 2))
        self.assertEqual(report.effects(123, 1, 2, 0), (6, 0))
        self.assertEqual(report.effects(180, 1, 2, 0), (4, 2))
        self.assertEqual(report.effects(10, 0, 0, 0), (report.ALL, report.ALL))

    def test_static_rank(self):
        """Repeated code and loop variants cannot give a single origin extra votes."""
        a = dict(origin="one", shape="a", code="x", instructions=10,
                 families={"shift+add": {"packed": 1}, "add+add": {"packed": 4, "saved": 100000}})
        b = dict(origin="two", shape="b", code="y", instructions=5,
                 families={"shift+add": {"packed": 2}})
        ranking = report.rank(dict(a=a, b=b, alias=dict(a, origin="three"), loop=dict(a, code="z")))
        self.assertEqual(ranking[0], dict(family="shift+add", breadth=2, coverage=0.25))
        self.assertEqual(ranking[1], dict(family="add+add", breadth=1, coverage=0.2))
