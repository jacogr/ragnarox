# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline negative checks for STF framing and state codec consumption."""

import tempfile
from pathlib import Path
import unittest

import components
import examples


class ComponentTests(unittest.TestCase):
    def test_pools_and_queues(self):
        """Keep distinct boundaries even when the pools change size."""
        zero = "0x" + "00" * 32
        queues = [[zero] * 80, [zero] * 80]
        source = {
            "input": {"slot": 1, "auths": []}, "output": None,
            "pre_state": {"auth_pools": [[], []], "auth_queues": queues},
            "post_state": {"auth_pools": [[zero], []], "auth_queues": queues},
        }
        raw = b"\x01" + bytes(4 + 2 + 5120) + b"\x01" + bytes(33 + 5120)
        spans = components.spans(raw, source, "authorizations", 2)
        self.assertEqual([(i, len(b)) for _, i, b in spans], [(1, 2), (2, 5120), (1, 34), (2, 5120)])
        # A tiny authorization sequence cannot stand in for all 341 cores.
        with self.assertRaisesRegex(ValueError, "dimensions"):
            components.spans(raw, source, "authorizations", 341)
        # Reject a changed input, a displaced post-state, truncation and a suffix.
        for bad in (raw[1:], raw[:7] + b"\0" + raw[7:], raw[:-1], raw + b"\0"):
            with self.assertRaises(ValueError):
                components.spans(bad, source, "authorizations", 2)

    def test_history(self):
        """Verify hash order and separate absent heights from present zero peaks."""
        zero = "0x" + "00" * 32
        record = {"header_hash": zero, "beefy_root": "0x" + "11" * 32, "state_root": zero,
                  "slot": 257, "reported": []}
        source = {
            "input": {"header_hash": zero, "parent_state_root": zero, "accumulate_root": zero,
                      "slot": 0, "work_packages": []}, "output": None,
            "pre_state": {"beta": {"history": [], "mmr": {"peaks": []}}},
            "post_state": {"beta": {"history": [record], "mmr": {"peaks": [None, zero]}}},
        }
        header = b"\x01" + bytes(32) + b"\x11" * 32 + bytes(32)
        post = header + b"\x01\x01\0\0\0\x02\0\x01" + bytes(32)
        raw = bytes(103) + post
        self.assertEqual(components.spans(raw, source, "history", 2)[1], ("post_state", 3, post))
        record["beefy_root"], record["state_root"] = record["state_root"], record["beefy_root"]
        with self.assertRaisesRegex(ValueError, "post_state"):
            components.spans(raw, source, "history", 2)

    def test_native_boundaries(self):
        """Require complete native consumption for every component and profile."""
        with tempfile.TemporaryDirectory(dir=examples.ROOT / "build") as tmp:
            lib = components.compile_bridge(Path(tmp))
            # The same two-byte empty history is valid under either profile.
            for full, cores in ((False, 2), (True, 341)):
                # Empty pools retain one count per core. Queues have fixed width.
                for chapter, data in ((1, bytes(cores)), (2, bytes(cores * 2560)), (3, bytes(2))):
                    examples.roundtrip(lib, "complete", chapter, full, data)
                    # Neither short input nor unconsumed bytes may succeed.
                    for bad in (data[:-1], data + b"\0"):
                        with self.assertRaisesRegex(ValueError, "rejected"):
                            examples.roundtrip(lib, "bad length", chapter, full, bad)


# Run separately from the repository test tree.
if __name__ == "__main__":
    unittest.main()
