# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check chapter isolation, counter propagation and mixed root validation."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import replay


class ReplayTests(unittest.TestCase):
    def test_substitute(self):
        """Use computed objects and preserve every unrelated raw entry."""
        a, b, c = map(replay.key, (1, 2, 3))
        post = {a: b"one", b: b"two", c: b"three"}
        x, y = bytes(bytearray(post[a])), bytes(bytearray(post[c]))
        mixed = replay.substitute(post, x, y)
        self.assertIsNot(mixed, post)
        self.assertIs(mixed[a], x)
        self.assertIs(mixed[c], y)
        self.assertIs(mixed[b], post[b])
        # Reject the first differing byte or a different length in either chapter.
        for pools, records, offset in ((b"ony", y, 2), (x, b"thre", 4), (x, y + b"x", 5)):
            with self.assertRaisesRegex(ValueError, f"byte {offset}"):
                replay.substitute(post, pools, records)

    def test_inputs(self):
        """Pass the posterior queue and output log without either target value."""
        a, b, c, log = map(replay.key, (1, 2, 3, 16))
        prior = {a: b"old pools", b: b"old queue", c: b"old history"}
        post = {a: b"new pools", b: b"new queue", c: b"new history", log: b"log"}
        with patch.object(replay.authorization, "transition", return_value=(post[a], 1)) as auth, \
             patch.object(replay.history, "transition", return_value=(post[c], True, True, 2)) as history, \
             patch.object(replay.verify, "rebuild") as root:
            counts = replay.step((1, 2, 3), "case", b"block", prior, post, b"root")
        auth.assert_called_once_with(1, prior[a], post[b], b"block")
        history.assert_called_once_with(2, prior[c], b"block", post[log])
        root.assert_called_once_with(3, "case", (post, b"root"), verbose=False)
        self.assertEqual(counts["queue_changes"], 1)
        self.assertEqual(counts["packages"], 2)
        self.assertEqual(counts["nonempty_outputs"], 1)
        self.assertEqual(counts["evictions"], 1)
        self.assertEqual(counts["removals"], 1)

    def test_root(self):
        """Reject an unrelated posterior entry with an incorrect supplied root."""
        with tempfile.TemporaryDirectory(dir=replay.verify.ROOT / "build") as tmp:
            lib = replay.verify.compile_bridge(Path(tmp))
            post = {replay.key(1): b"a", replay.key(3): b"b", replay.key(4): b"c"}
            mixed = replay.substitute(post, b"a", b"b")
            with self.assertRaisesRegex(ValueError, "expected"):
                replay.verify.rebuild(lib, "bad root", (mixed, bytes(32)), verbose=False)


# Keep host tests separate from routine repository checks.
if __name__ == "__main__":
    unittest.main()
