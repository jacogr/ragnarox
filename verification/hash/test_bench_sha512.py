# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Validate SHA-512 padding cases and matching contiguous and split timing rows."""

import hashlib
import unittest

import bench
import bench_sha512 as sha


class ShaTests(unittest.TestCase):
    def test_inventory(self):
        """Check total lengths and the two mandatory 32-byte spans."""
        data = sha.inventory()
        self.assertEqual(sha.calls(111), 2 * sha.calls(112))
        self.assertEqual(sha.calls(112), sha.calls(239))
        self.assertLess(sha.calls(240), sha.calls(239))
        self.assertTrue({64, 105, 107, 109, 111, 112, 113, 127, 128, 129} <= set(sha.PARTS))
        # Reconstruct each digest incrementally from the actual message bytes.
        for n in sha.SIZES:
            digest, message, data = data[:64], data[64:64+n], data[64+n:]
            h = hashlib.sha512()
            # Include an empty final span at exactly 64 bytes.
            for part in (message[:32], message[32:64], message[64:]):
                h.update(part)
            self.assertEqual(h.digest(), digest)
        self.assertFalse(data)

    def test_shapes(self):
        """Check both offsets and reject extra, missing or misidentified timings."""
        lines = [f"{shape},{n},{offset},{i},{sha.calls(n)},{order},{shape*100},50,200"
                 for n in sha.SIZES for offset in (0, 1)
                 for shape in ((1, 3) if n >= 64 else (1,))
                 for i, order in enumerate(bench.ORDERS, 1)]
        results = sha.samples(lines)
        self.assertEqual(len(results["single"]), len(sha.SIZES) * 2)
        self.assertEqual(len(results["parts"]), len(sha.PARTS) * 2)
        self.assertEqual(results["single"][0]["median_ragnarox_over"]["sha2"], 2)
        self.assertEqual(results["parts"][0]["median_ragnarox_over"]["OpenSSL"], 1.5)
        # Reject the correct row count with the wrong shape or payload size too.
        for bad in (lines[:-1], lines + lines[:1], ["3" + lines[0][1:], *lines[1:]],
                    [lines[0].replace("1,0,", "1,2,", 1), *lines[1:]]):
            with self.assertRaises(ValueError):
                sha.samples(bad)

    def test_compression(self):
        """Recognize ARM and Darwin mnemonics without mistaking function names for opcodes."""
        self.assertEqual(sha.compression("0000 <rx_sha512>:")["path"], "portable")
        asm = " sha512h q0\n sha512h2 q1\n sha512su0 v2\n sha512su1 v3"
        self.assertEqual(sha.compression(asm)["path"], "arm-sha512")
        self.assertEqual(sha.compression(asm.replace(" v", ".2d v"))["path"], "arm-sha512")
        with self.assertRaises(ValueError):
            sha.compression(" sha512h q0")
