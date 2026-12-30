# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Two concurrent callers share a single judgment reservation."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest

from edkeys import ed25519
from guard import JudgmentGuard


class GuardTest(unittest.TestCase):
    def test_inflight(self):
        """Hold the external call open while another fork attempts both signs."""
        guard = JudgmentGuard()
        key, _ = ed25519(1, b"", first=5)
        yes, no = b"jam_valid" + bytes(32), b"jam_invalid" + bytes(32)
        started, release = Event(), Event()

        def provider(message):
            """Synchronize on entry to the real provider without timing assumptions."""
            started.set()
            self.assertTrue(release.wait(10))
            return ed25519(1, message, first=5)

        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(guard.sign, key, yes, provider)
            # Keep the first request in flight until both concurrent checks finish.
            try:
                self.assertTrue(started.wait(10))
                self.assertIsNone(guard.sign(key, no, self.fail))
                self.assertIsNone(guard.sign(key, yes, self.fail))
            # An assertion failure must also unblock the provider before pool shutdown.
            finally:
                release.set()
            signed = pending.result()
        self.assertEqual(signed, ed25519(6, yes)[1][-64:])
        self.assertEqual(guard.sign(key, yes, self.fail), signed)
        self.assertIsNone(guard.sign(key, no, self.fail))
        # Neither another key nor a different digest shares that reservation.
        other, _ = ed25519(1, b"")
        self.assertIsNotNone(guard.sign(other, no, lambda m: ed25519(1, m)))
        other_report = b"jam_invalid" + bytes([1]) * 32
        self.assertIsNotNone(guard.sign(key, other_report, lambda m: ed25519(1, m, first=5)))

    def test_uncertain(self):
        """A missing response does not imply the signature was never issued."""
        guard = JudgmentGuard()
        key, _ = ed25519(1, b"")
        with self.assertRaises(ValueError):
            guard.sign(key, b"jam_invalid" + bytes(32), lambda m: ed25519(1, m, first=1))
        self.assertIsNone(guard.sign(key, b"jam_valid" + bytes(32), self.fail))
        with self.assertRaises(ValueError):
            guard.sign(key, b"jam_valid" + bytes(31), self.fail)


# Keep the concurrency check outside normal native tests.
if __name__ == "__main__":
    unittest.main()
