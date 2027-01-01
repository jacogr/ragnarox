# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check complete observation windows without launching any validators."""

import json
from pathlib import Path
import tempfile
import unittest

from outage import observations


class Windows(unittest.TestCase):
    """Model the five uninterrupted owners and one fresh process."""

    def setUp(self):
        """Use a late controller shutdown so the scheduled cutoff matters."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.log = Path(directory.name) / "samples"
        self.report = dict(survivors=[1, 2, 3, 4, 5], offline=20, resume=35,
                           returned=166, end=56, pid=6)
        self.node = dict(finalized="h", history={"h": dict(root="r", parent="p")})
        head = dict(hash="h", slot=25, posteriorRoot="r", parent="p")
        self.six = [dict(pid=i+1, heads=dict(finalized=head)) for i in range(6)]
        self.five = self.six[:5] + [dict(pid=None, gap="offline")]

    def read(self, before=None, after=None):
        """Model complete SDK batches independent of any signing events."""
        rows = [before or (21, 24, self.five), after or (36, 37.0001, self.six)]
        self.log.write_text("".join(json.dumps(dict(start=a, end=b, samples=s)) + "\n"
                                    for a, b, s in rows))
        return observations(self.log, self.report, self.node)

    def test_bounds(self):
        """Only complete reads establish an upper bound on convergence."""
        self.assertEqual(self.read(), 2001)
        stale = [dict(pid=1, gap="stale")] + self.five[1:]
        # Neither an overlapping batch nor a partial quorum proves progress.
        for row in [(19, 24, self.five), (34, 36, self.five), (20, 25, self.six), (20, 25, stale)]:
            with self.assertRaises(RuntimeError):
                self.read(before=row)
        wrong = self.six[:5] + [dict(self.six[5], pid=7)]
        # Exclude another process and any completion outside the live deadline.
        for row in [(33, 38, self.six), (54, 55.1, self.six), (36, 37, self.five), (36, 37, wrong)]:
            with self.assertRaises(RuntimeError):
                self.read(after=row)


# No test execution when imported by discovery.
if __name__ == "__main__":
    unittest.main()
