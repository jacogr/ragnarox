# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay ordered SDK observations against a path with a skipped slot."""

import unittest

from pressure import verify_finality


def replay(slots, reconnect=2, times=(7, 8, 9, 10)):
    """Use a direct child of genesis so both headers belong to the same path."""
    root = {"slot": 0, "hash": "00" * 32}
    child = {"slot": 2, "hash": "22" * 32, "parent": root["hash"]}
    heads = {h["slot"]: {"genesis": root["hash"], "finalized": h} for h in (root, child)}
    samples = [{"elapsed": t, "heads": heads[s]} for t, s in zip(times, slots, strict=True)]
    report = {"samples": samples, "blocked": [{"elapsed": 29, "stable": 25}]}
    return verify_finality(report, heads[reconnect], [child, root] if reconnect else [root])


class PressureFinality(unittest.TestCase):
    # Repeated observations are valid, and a direct child may skip slot 1.
    def test_equal_slots_and_progress(self):
        old, new = replay([0, 0, 2, 2])
        self.assertEqual((old["slot"], new["slot"]), (0, 2))

    # Returning to genesis violates finality even on a single ancestry path.
    def test_rollback_on_same_path(self):
        with self.assertRaisesRegex(AssertionError, "finality rollback"):
            replay([0, 2, 0, 2])

    # A fresh connection must retain the last observed finalized slot or advance.
    def test_rollback_at_reconnect(self):
        with self.assertRaisesRegex(AssertionError, "finality rollback"):
            replay([0, 0, 2, 2], reconnect=0)

    # Check ordering even before the socket queues stabilize.
    def test_rollback_outside_stable_window(self):
        with self.assertRaisesRegex(AssertionError, "finality rollback"):
            replay([2, 0, 0, 2], times=(1, 3, 7, 10))

    # An earlier advance cannot establish progress during sustained pressure.
    def test_progress_only_before_pressure(self):
        with self.assertRaises(AssertionError):
            replay([0, 2, 2, 2], times=(1, 3, 7, 10))


# Keep transcript replay outside the ordinary test tree.
if __name__ == "__main__":
    unittest.main()
