# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generated streaming checks independent of external trace data."""

import hashlib
import unittest
from unittest.mock import MagicMock, patch

import sweep


class SweepTests(unittest.TestCase):
    def test_manifest(self):
        """Hash in lexical order but traverse genesis before numbered steps."""
        root = MagicMock()
        root.__truediv__.return_value.read_bytes.return_value = b"{}"
        digest = hashlib.sha256(b"{}").hexdigest()
        first = "traces/sample/genesis.json"
        second = "traces/sample/00000001.json"
        lines = f"{digest}  {second}\n{digest}  {first}\n"
        expected = hashlib.sha256(lines.encode()).hexdigest()
        self.assertEqual(list(sweep.manifest(root, "sample", 1, expected)), [first, second])
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            sweep.manifest(root, "sample", 2, expected)
        with self.assertRaisesRegex(ValueError, "changed"):
            sweep.step_states(root, first, "bad", True)

    @patch("sweep.verify.rebuild")
    @patch("sweep.step_states")
    def test_discontinuity(self, states, rebuild):
        """Stop at a changed map even if the supplied state roots agree."""
        initial = ({1: b""}, bytes(32))
        states.side_effect = [(None, initial), (({}, bytes(32)), initial)]
        totals = {"genesis": 0}
        with self.assertRaisesRegex(ValueError, "step1: pre-state differs"):
            sweep.check_family(None, None, {"genesis": "", "step1": ""}, totals)
        rebuild.assert_called_once_with(None, "genesis", initial)
        self.assertEqual(totals["genesis"], 1)
