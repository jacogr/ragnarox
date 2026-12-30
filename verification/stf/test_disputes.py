# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Host checks for isolated dispute framing, independent of the pinned suite."""

import copy
import unittest

import disputes


def empty():
    """A synthetic no-op with empty validator vectors for framing tests only."""
    sets = dict(good=[], bad=[], wonky=[], offenders=[])
    state = {"psi": sets, "rho": [None, None], "tau": 0, "kappa": [], "lambda": []}
    xt = dict(verdicts=[], culprits=[], faults=[])
    return dict(input=dict(disputes=xt), pre_state=state, post_state=copy.deepcopy(state),
                output=dict(ok=dict(offenders_mark=[])))


class Framing(unittest.TestCase):
    def test_exact_input_spans(self):
        """Keep posterior bytes out of every native argument."""
        parts, code, target = disputes.frame(bytes(29), empty(), 2)
        self.assertEqual(parts, (bytes(3), bytes(4), bytes(2), bytes(6)))
        self.assertIsNone(code)
        self.assertEqual(target, bytes(7))
        with self.assertRaises(ValueError):
            disputes.frame(bytes(30), empty(), 2)

    def test_rejection_unchanged(self):
        """An error cannot change even an otherwise well-formed set."""
        source = empty()
        source["output"] = dict(err="bad_signature")
        raw = bytes(15) + bytes([1, 12]) + bytes(12)
        _, code, target = disputes.frame(raw, source, 2)
        self.assertEqual(code, "bad_signature")
        self.assertIsNone(target)
        source["post_state"]["psi"]["good"].append("0x" + "00" * 32)
        with self.assertRaisesRegex(ValueError, "changed state"):
            disputes.frame(raw, source, 2)

    def test_profile_width(self):
        """The wrong number of options cannot be a profile alias."""
        with self.assertRaisesRegex(ValueError, "number of cores"):
            disputes.frame(bytes(29), empty(), 341)


# Support direct execution alongside unittest discovery.
if __name__ == "__main__":
    unittest.main()
