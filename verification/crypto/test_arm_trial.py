# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check ARM code selection without requiring a native ARM host."""

import unittest

from arm_trial import code_counts

SCALAR = "<fe.mul>:\numulh\n\n<fe.square>:\numulh\n\n<point.joint>:\n"
VECTOR = (SCALAR + "bl <double4>\nbl <mixed4>\nbl <mixed4>\n\n<double4>:\n\n<mixed4>:\n\n"
          "<mul4>:\numull\numull2\nldr q0, [sp]\n\n<square4>:\numlal\numlal2\n")


class ArmTrialTests(unittest.TestCase):
    def test_counts(self):
        """Keep high and low products separate and count stack references per symbol."""
        self.assertEqual(code_counts("scalar", SCALAR)["fe.mul"]["umulh"], 1)
        code = code_counts("vector", VECTOR)
        self.assertEqual(code["mul4"]["umull"], 1)
        self.assertEqual(code["mul4"]["stack_operands"], 1)
        self.assertEqual(code["square4"]["umlal2"], 1)
        self.assertEqual(code["square4"]["stack_operands"], 0)

    def test_selection(self):
        """Reject swapped objects, missing calls and missing widening instructions."""
        with self.assertRaises(ValueError):
            code_counts("scalar", VECTOR)
        # Each independent change invalidates the current path.
        for asm in (SCALAR, VECTOR.replace("bl <double4>", ""), VECTOR.replace("umlal", "add")):
            with self.assertRaises(ValueError):
                code_counts("vector", asm)
