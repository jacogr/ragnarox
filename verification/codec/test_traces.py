# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Small offline checks for independent trace boundaries and link accounting."""

from collections import Counter
from contextlib import redirect_stdout
import hashlib
from io import StringIO
from pathlib import Path
import tempfile
import unittest

import traces


class TraceTests(unittest.TestCase):
    def test_lengths(self):
        """Check both prefix and tail bytes at width changes."""
        # Include both neighbors of the first two width changes.
        for n, expected in ((0, "00"), (127, "7f"), (128, "8080"), (16383, "bfff"), (16384, "c00040")):
            self.assertEqual(traces.natural(n).hex(), expected)

    def test_frame(self):
        """State comparison must include values and end exactly at EOF."""
        before = {"state_root": "0x" + "11" * 32, "keyvals": []}
        after = {"state_root": "0x" + "22" * 32, "keyvals": [
            {"key": "0x" + "01" * 31, "value": "0x1234"}]}
        source = {"pre_state": before, "post_state": after}
        pre = b"\x11" * 32 + b"\0"
        post = b"\x22" * 32 + b"\x01" * 32 + b"\x02\x12\x34"
        data = pre + b"block" + post
        self.assertEqual(traces.frame(data, source, False), (b"block", pre[:32], post[:32]))
        # Cover both ends, an altered value and an empty middle.
        for bad in (data[1:], data + b"x", data[:-1] + b"x", pre + post):
            with self.assertRaises(ValueError):
                traces.frame(bad, source, False)

    def test_seal(self):
        """Hash the signed header only and reject extra block bytes at decode."""
        with tempfile.TemporaryDirectory(dir=traces.examples.ROOT / "build") as tmp:
            lib = traces.examples.compile_bridge(Path(tmp))
            header = {"epoch_mark": None, "tickets_mark": None, "offenders_mark": [], "seal": "0x" + "00" * 96}
            block = bytes(304)
            digest = traces.signed_hash(lib, block, header)
            self.assertEqual(digest, hashlib.blake2b(block[:297], digest_size=32).digest())
            changed = bytes(296) + b"\x01" + bytes(7)
            with self.assertRaisesRegex(ValueError, "boundary"):
                traces.signed_hash(lib, changed, header)
            header["seal"] = "0x" + "00" * 95 + "01"
            self.assertNotEqual(digest, traces.signed_hash(lib, changed, header))
            traces.examples.roundtrip(lib, "complete", 0, False, changed)
            with self.assertRaisesRegex(ValueError, "rejected"):
                traces.examples.roundtrip(lib, "trailing", 0, False, changed + b"\x00")

    def test_links(self):
        """A valid round trip cannot mask a broken parent or state link."""
        # Change only one reference while holding the supplied block fixed.
        for index, field in enumerate(("parents", "prior_roots", "state_links")):
            counts = Counter(blocks=1)
            values = [bytes(32)] * 3
            values[index] = bytes([1]) * 32
            block = bytes(64)
            # Changing pre-state should isolate the header mismatch.
            if index == 1:
                values[2] = values[1]
            with redirect_stdout(StringIO()) as output:
                traces.check_links(counts, "sample", block, *values)
            self.assertIn(field, output.getvalue())
            self.assertEqual(counts["blocks"], 1)
            self.assertEqual(counts["gaps"], 1)
            self.assertEqual(counts[field], 0)

    def test_replacement(self):
        """The bytes seen by the native adapter must still match preflight."""
        with tempfile.TemporaryDirectory(dir=traces.examples.ROOT / "build") as tmp:
            root = Path(tmp)
            (root / "step.bin").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                traces.checked(root, "step.bin", hashlib.sha256(b"original").hexdigest())


# Permit direct execution outside the repository test tree.
if __name__ == "__main__":
    unittest.main()
