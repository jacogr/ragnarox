# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check corpus and measurement rejection without network or timed code."""

import unittest
from unittest.mock import patch

import bench
import inputs


class BenchmarkTests(unittest.TestCase):
    def test_target_flags(self):
        """Check native target parity and rejection of unsupported architectures."""
        self.assertEqual(bench.target_flags("x86_64", "Darwin"), ([], []))
        self.assertEqual(bench.target_flags("x86_64", "Linux"),
                         (["-march=x86-64-v3", "-mtune=generic"], ["-C", "target-cpu=x86-64-v3"]))
        # Check both host spellings independently of the test runner.
        for arch in ("arm64", "aarch64"):
            self.assertEqual(bench.target_flags(arch, "Darwin"), ([], []))
            self.assertEqual(bench.target_flags(arch, "Linux"),
                             (["-march=armv8.2-a+sha3", "-mtune=generic"],
                              ["-C", "target-cpu=generic", "-C",
                               "target-feature=+crc,+dpb,+lor,+lse,+pan,+ras,+rdm,+sha2,+sha3,+vh"]))
        with self.assertRaises(ValueError):
            bench.target_flags("unknown")

    def test_epoch_selection(self):
        """Require the correct validator set and reject older signatures."""
        self.assertEqual(inputs.validators(3, 3, "active", "previous"), "active")
        self.assertEqual(inputs.validators(3, 2, "active", "previous"), "previous")
        with self.assertRaises(ValueError):
            inputs.validators(3, 1, "active", "previous")

    def test_bad_stream(self):
        """Reject empty, malformed and correctly sized but unauthenticated corpora."""
        # Exercise count, field width and digest failures independently.
        for rows in ([], [(bytes(31), bytes(64), b"")], [(bytes(32), bytes(64), b"")] * 5):
            with self.assertRaises(ValueError):
                inputs.encode("rfc8032", rows)

    @patch.object(bench, "GROUPS", {"example": (5, "test")})
    def test_rounds(self):
        """Verify units, paired ratios and rejection of incomplete or biased samples."""
        orders = ["120", "201", "210", "102", "021", "012"] * 2
        lines = [f"example,5,{i},360,{order},720000,360000,1440000"
                 for i, order in enumerate(orders, 1)]
        group = bench.samples(lines)["example"]
        self.assertEqual(list(group["median_us"].values()), [2, 1, 4])
        self.assertEqual(list(group["median_ragnarox_over"].values()), [2, 0.5])
        # Reject missing, duplicated and out-of-order rounds.
        for bad in ([], lines[:-1], lines + lines[:1], lines[::-1]):
            with self.assertRaises(ValueError):
                bench.samples(bad)
        # Change one field at a time to isolate each round validation check.
        for old, new in ((",5,", ",4,"), (",360,", ",359,"), ("120", "012"), ("720000", "0")):
            with self.assertRaises(ValueError):
                bench.samples([lines[0].replace(old, new), *lines[1:]])

    @patch.object(bench.platform, "system", return_value="Linux")
    @patch.object(bench.Path, "read_text", return_value="CPU part : 0xd40\nCPU part : 0xd40\n"
                  "CPU part : 0xd49\nCPU implementer : 0x41\nSerial : private")
    def test_cpu_identity(self, read, system):
        """Keep distinct ARM parts even if the host lacks a model description."""
        with patch.object(bench, "capture", side_effect=FileNotFoundError):
            fields = bench.cpu_identity()
        self.assertEqual(fields, {"CPU part": ["0xd40", "0xd49"], "CPU implementer": ["0x41"]})
        with patch.object(bench, "capture", return_value="Model name: Example"):
            self.assertEqual(bench.cpu_label(bench.cpu_identity()),
                             "CPU part=0xd40/0xd49, CPU implementer=0x41, model name=Example")
