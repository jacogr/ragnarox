# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the stopped reader with independently encoded private journal bytes."""

import fcntl
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from checkpoint import BUILD
from matched import PROFILE
from prefix import le, tip
from publication import operation
from restart import GENESIS, read_native_stopped


class NativeStopped(unittest.TestCase):
    """Keep the supplied trust anchor outside the candidate store."""

    def setUp(self):
        """Publish two transactions with a binary key and an empty value."""
        tmp = tempfile.TemporaryDirectory(dir=BUILD)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "owner"
        self.root.mkdir()
        self.db = self.root / "db"
        self.db.mkdir()
        (self.db / "lock").touch()
        self.identity = bytes(range(32)) + GENESIS + PROFILE + bytes(1)
        self.zero = tip(self.identity, 0, 0, bytes(32), b"")
        self.first = operation(b"a\0", b"first", False) + operation(b"", b"", True)
        self.one = tip(self.identity, 1, 213 + len(self.first), self.zero[-32:], self.first)
        self.prefix = self.one + self.first
        self.second = operation(b"a\0", b"", True) + operation(b"a\0", b"last", True)
        self.head = self.append(self.second)
        self.log = self.prefix + self.head + self.second
        self.rows = {b"a\0": b"last", b"": b""}

    def append(self, payload, *, identity=None, number=2, previous=None, adjust=0):
        """Reseal deliberately malformed second records to reach structural checks."""
        end = len(self.prefix) + 213 + len(payload) + adjust
        header = tip(identity or self.identity, number, end, previous or self.one[-32:], payload)
        self.install(self.prefix + header + payload, header)
        return header

    def install(self, log, head):
        """Write only disposable fixtures, never the trusted input."""
        (self.db / "log").write_bytes(log)
        (self.db / "tip").write_bytes(head)

    def read(self, head=None, identity=None, *, include_files=False):
        """Supply the independently constructed expected identity and exact tip."""
        return read_native_stopped(self.root, store_id=self.identity if identity is None else identity,
                                   trusted_tip=self.head if head is None else head,
                                   include_files=include_files)

    def test_snapshot(self):
        """Check exact overwritten bytes, a zero-length gate and a pinned empty history."""
        expected = {"db/lock": b"", "db/log": self.log, "db/tip": self.head}
        sizes = {"db/lock": 0, "db/log": len(self.log), "db/tip": 213}
        snapshot = self.read(include_files=True)
        self.install(b"", self.zero)
        self.assertEqual(snapshot, (self.rows, expected, sizes))
        expected.update({"db/log": b"", "db/tip": self.zero})
        sizes["db/log"] = 0
        self.assertEqual(self.read(self.zero, include_files=True), ({}, expected, sizes))

    def test_capture_reads(self):
        """Require one pass over the tip and log while both locks exclude writers."""
        read = os.read
        observed = bytearray()

        def guarded(fd, count):
            """Probe lock exclusion independently at each descriptor read."""
            # Neither a new owner nor a direct writer may enter during capture.
            for path in (self.root, self.db / "lock"):
                probe = os.open(path, os.O_RDONLY)
                # A nonblocking exclusive probe must fail while capture holds the lock.
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                # Release even an unexpectedly acquired lock before the next check.
                finally:
                    os.close(probe)
            data = read(fd, count)
            observed.extend(data)
            return data

        with patch("restart.os.read", guarded):
            self.read(include_files=True)
        self.assertEqual(observed, self.head + self.log)

    def test_capture_refusals(self):
        """Never return a partial snapshot or fall back to another archive."""
        with self.assertRaises(ValueError):
            self.read(identity=bytes(97), include_files=True)
        with self.assertRaises(ValueError):
            self.read(self.one, include_files=True)
        self.install(self.log[:-1] + b"!", self.head)
        with self.assertRaisesRegex(ValueError, "payload digest"):
            self.read(include_files=True)
        self.install(self.log, self.head)
        (self.root / "node.sqlite").touch()
        with self.assertRaisesRegex(ValueError, "owner inventory"):
            self.read(include_files=True)

    def test_exact_history(self):
        """Accept repeated upserts and only the explicitly pinned empty store."""
        self.assertEqual(self.read(), self.rows)
        self.assertEqual((self.db / "log").read_bytes(), self.log)
        self.assertEqual((self.db / "tip").read_bytes(), self.head)
        self.install(b"", self.zero)
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.read(self.zero), {})

    def test_trust(self):
        """Refuse wrong identity fields, mode, old anchors and descendants."""
        # Disagree independently on instance, genesis, profile and mode.
        for offset in (0, 32, 64, 96):
            changed = bytearray(self.identity)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.read(identity=bytes(changed))
        # Challenge the external anchor without changing the files.
        for head in (b"", self.one, self.zero, self.head[:-1], self.head + b"x"):
            with self.subTest(size=len(head)), self.assertRaises(ValueError):
                self.read(head)
        self.install(self.prefix, self.one)
        with self.assertRaises(ValueError):
            self.read()

    def test_extent(self):
        """Reject torn files, unpublished bytes and damage hidden by a later upsert."""
        # Cover a missing extent, a short write, a tail and prior damage.
        for log in (b"", self.log[:-1], self.log + b"x", self.log[:213] + bytes(len(self.first))
                    + self.log[len(self.prefix):], bytes(213) + self.log[213:]):
            self.install(log, self.head)
            with self.assertRaises(ValueError):
                self.read()
        # Keep the trusted head fixed while damaging the tip file.
        for head in (b"", self.head[:-1], self.head + bytes(1)):
            self.install(self.log, head)
            with self.assertRaises(ValueError):
                self.read()

    def test_links(self):
        """Even a matching tip cannot authorize broken ancestry or an invalid extent."""
        # Break one link or length at a time.
        for args in (dict(number=3), dict(previous=bytes(32)), dict(adjust=-1), dict(adjust=1)):
            head = self.append(self.second, **args)
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.read(head)
        # Recompute the final header after corrupting only an earlier identity.
        one = tip(bytes(97), 1, len(self.prefix), self.zero[-32:], self.first)
        self.prefix = one + self.first
        head = self.append(self.second, previous=one[-32:])
        with self.assertRaises(ValueError):
            self.read(head)

    def test_mutations(self):
        """Reject duplicates within and across commits and malformed wire lengths."""
        insert = operation(b"key", b"value", False)
        # Recompute the trusted head so invalid mutations reach replay.
        for payload in (b"", insert * 2, self.first, b"\x02" + insert[1:], insert[:-1],
                        insert + b"\0", b"\0" + le(2**64 - 1), b"\1" + le(0) + le(2**64 - 1)):
            head = self.append(payload)
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.read(head)

    def test_ambiguous_owner(self):
        """Refuse mixed layouts even when the native subtree is intact."""
        legacy = self.root / "node.sqlite"
        legacy.write_bytes(b"legacy")
        with self.assertRaisesRegex(ValueError, "owner inventory"):
            self.read()
        self.assertEqual(legacy.read_bytes(), b"legacy")

    def test_inventory(self):
        """Do not follow aliases, open a FIFO for blocking IO or recover a pending tip."""
        # An unrecognized entry and a known pending tip both preclude a clean read.
        for name in ("extra", "pending"):
            file = self.db / name
            file.write_bytes(self.head)
            with self.assertRaises(ValueError):
                self.read()
            self.assertEqual(file.read_bytes(), self.head)
            file.unlink()
        (self.db / "lock").write_bytes(b"x")
        with self.assertRaises(ValueError):
            self.read()
        (self.db / "lock").write_bytes(b"")
        # Challenge each required member without polluting the owner inventory.
        for name in ("lock", "tip", "log"):
            file = self.db / name
            saved = file.rename(self.root.parent / name)
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.read()
            # Vary the alias or special file while keeping the expected name.
            for make in (lambda: file.symlink_to(saved), lambda: os.link(saved, file), lambda: os.mkfifo(file)):
                make()
                with self.assertRaises((ValueError, OSError)):
                    self.read()
                file.unlink()
            saved.rename(file)

    def test_locks(self):
        """Reject contention at both boundaries and release all descriptors on error."""
        # Hold one of the two locks independently for each refusal.
        for path in (self.root, self.db / "lock"):
            fd = os.open(path, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    self.read()
            finally:
                os.close(fd)
            self.assertEqual(self.read(), self.rows)

    def test_close(self):
        """A delayed close error invalidates the result without skipping later closes."""
        close = os.close
        # Inject one failure at each close position in reverse acquisition order.
        for fail in range(5):
            seen = []

            def checked(fd):
                """Release the real descriptor before simulating a reported failure."""
                close(fd)
                seen.append(fd)
                # Report failure only on the selected close.
                if len(seen) == fail + 1:
                    raise OSError("close failed")

            # Neither rows nor a complete capture can escape a failed close.
            for capture in (False, True):
                seen.clear()
                with patch("restart.os.close", checked), self.assertRaisesRegex(OSError, "close failed"):
                    self.read(include_files=capture)
                self.assertEqual(len(set(seen)), 5)
            self.assertEqual(self.read(), self.rows)


# Keep imports free of test execution.
if __name__ == "__main__":
    unittest.main()
