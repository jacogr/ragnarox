# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Lock the public validator order and signing input across both profiles."""

import hashlib
import unittest

from edkeys import ed25519, ed25519_batch


class PublicFixture(unittest.TestCase):
    def test_profiles(self):
        """Check exact packed output, distinct keys and the shared Tiny prefix."""
        message = b"jam_guarantee" + bytes(32)
        tiny, tiny_sigs = ed25519(6, message)
        full, full_sigs = ed25519(1023, message)
        self.assertEqual(full[:192], tiny)
        self.assertEqual(full_sigs[:384], tiny_sigs)
        self.assertEqual(len(set(full[i:i + 32] for i in range(0, len(full), 32))), 1023)
        self.assertEqual(hashlib.sha256(full + full_sigs).hexdigest(),
                         "d6019efa0d51fb7437850e1d365cd14fabef75edad95167017493f14879c7f4d")
        other, signatures = ed25519(6, message + b"\0")
        self.assertEqual(other, tiny)
        self.assertNotEqual(signatures, tiny_sigs)

    def test_single(self):
        """Select exactly one key without issuing signatures at other indices."""
        keys, signatures = ed25519(7, b"single")
        self.assertEqual(ed25519(1, b"single", first=6), (keys[-32:], signatures[-64:]))
        self.assertEqual(ed25519(1, b"last", first=1022)[0], ed25519(1023, b"last")[0][-32:])
        # An empty range at the end is valid but must never wrap around.
        self.assertEqual(ed25519(0, b"", first=1023), (b"", b""))
        # A nonempty request must start within the validator set.
        for first in (-1, 1023, True, 0.0):
            with self.assertRaises(ValueError):
                ed25519(1, b"", first=first)

    def test_batch(self):
        """Check individual binary frames across the Tiny seed boundary."""
        messages = [b"", b"\0", b"alpha\0omega", bytes(range(256))]
        keys, signatures = ed25519_batch(messages, first=4)
        # Compare with independent single-message provider invocations.
        for i, message in enumerate(messages):
            pair = keys[32 * i:32 * (i + 1)], signatures[64 * i:64 * (i + 1)]
            self.assertEqual(pair, ed25519(1, message, first=4 + i))
        self.assertEqual(ed25519_batch([], first=1023), (b"", b""))
        self.assertEqual(ed25519_batch([b"last"], first=1022), ed25519(1, b"last", first=1022))
        with self.assertRaises(ValueError):
            ed25519_batch(messages, first=1020)
        with self.assertRaises(TypeError):
            ed25519_batch(["text"])

    def test_bounds(self):
        """Reject impossible prefixes before invoking the provider."""
        self.assertEqual(ed25519(0, b""), (b"", b""))
        # Boolean values should never select a validator prefix.
        for value in (True, -1, 1024, 6.0):
            with self.assertRaises(ValueError):
                ed25519(value, b"")


# Allow direct execution outside the quick repository test tree.
if __name__ == "__main__":
    unittest.main()
