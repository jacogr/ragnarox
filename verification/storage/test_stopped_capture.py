# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build synthetic phase histories and manifests independently of the capture reader."""

import fcntl
from hashlib import sha256
import os
from pathlib import Path
import struct
import tempfile
import unittest

from checkpoint import BUILD
from matched import PROFILE
from prefix import tip
from publication import operation
from restart import GENESIS
from stopped_capture import read_capture


class StoppedCapture(unittest.TestCase):
    """Keep trusted evidence outside the disposable owner directories."""

    def setUp(self):
        """Install two successive writes and a third, read-only session."""
        tmp = tempfile.TemporaryDirectory(dir=BUILD)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.identity = bytes(range(32)) + GENESIS + PROFILE + b"\0"
        self.pins, self.data = {}, {}
        # The last two phases deliberately have identical heads.
        for phase, values in (("stopped", [b"a"]), ("partial", [b"a", b"b"]), ("5", [b"a", b"b"])):
            (self.root / phase / "db").mkdir(parents=True)
            self.history(phase, values)
        # Keep distinct diagnostic contents so swaps cannot pass as equal members.
        for name in ("5.raw", "5.err", "shards.json", "receipts.json", "lifecycle.json",
                     "bundle", "layout", "epoch", "report.json"):
            self.data[name] = name.encode() + b"\0"
            (self.root / name).write_bytes(self.data[name])
        self.seal()

    def history(self, phase, values, identity=None):
        """Predict each transaction before writing its bytes, including shadowed values."""
        identity = identity or self.identity
        head = tip(identity, 0, 0, bytes(32), b"")
        log = b""
        # Overwrite one key so a different ancestry can yield identical final rows.
        for generation, value in enumerate(values, 1):
            payload = operation(b"K", value, True)
            head = tip(identity, generation, len(log) + 213 + len(payload), head[-32:], payload)
            log += head + payload
        self.pins[phase] = (identity, head)
        # All three files belong to this session only.
        for member, data in (("lock", b""), ("log", log), ("tip", head)):
            name = f"{phase}/db/{member}"
            self.data[name] = data
            (self.root / name).write_bytes(data)

    def seal(self, names=None):
        """Encode the 18 entries in fixture insertion order without using reader constants."""
        records = []
        # Allow negative cases to duplicate, reorder or remove individual entries.
        for name in (self.data if names is None else names):
            data = self.data[name]
            records.append(name.encode() + struct.pack("<BQ32s", 0, len(data), sha256(data).digest()))
        self.publish(b"ragnarox/owner-5/v1\n" + b"".join(records))

    def publish(self, manifest):
        """Pin the intended bytes separately before installing the candidate."""
        self.digest = sha256(manifest).digest()
        (self.root / "manifest").write_bytes(manifest)

    def read(self, adjust=0):
        """Use an exact external size limit unless a test requests a short budget."""
        return read_capture(self.root, pins=self.pins, manifest_digest=self.digest,
                            max_bytes=sum(map(len, self.data.values())) + adjust)

    def test_frozen(self):
        """Replacing the trace, all other paths and both histories cannot affect a returned capture."""
        capture = self.read()
        # Substitute every member after close, including the independent event stream.
        for name in self.data:
            path = self.root / name
            path.unlink()
            path.write_bytes(b"replacement")
        self.assertEqual(len(capture.members), 18)
        self.assertEqual(capture.members, self.data)
        self.assertEqual(capture.members["5.err"], b"5.err\0")
        self.assertEqual(capture.archives, {"stopped": {b"K": b"a"}, "partial": {b"K": b"b"}, "5": {b"K": b"b"}})
        with self.assertRaises(TypeError):
            capture.members["5.err"] = b""
        with self.assertRaises(TypeError):
            capture.archives["5"][b"K"] = b""

    def test_prefix(self):
        """Refuse a separately valid divergent log even with the same final row and a fresh manifest."""
        self.history("5", [b"x", b"b"])
        self.seal()
        with self.assertRaisesRegex(ValueError, "phase prefix"):
            self.read()
        self.history("5", [b"a"])
        self.seal()
        with self.assertRaisesRegex(ValueError, "phase prefix"):
            self.read()

    def test_pins(self):
        """Reject absent, stale and cross-owner evidence independently of file digests."""
        final = self.pins.pop("5")
        with self.assertRaisesRegex(ValueError, "phase pins"):
            self.read()
        self.pins["5"] = self.pins["stopped"]
        with self.assertRaisesRegex(ValueError, "tip mismatch"):
            self.read()
        self.history("5", [b"a", b"b"], b"x" + final[0][1:])
        self.seal()
        with self.assertRaisesRegex(ValueError, "phase identity"):
            self.read()

    def test_manifest(self):
        """An independently pinned malformed manifest still fails canonical comparison."""
        names = list(self.data)
        # Reordering and equal-width duplicate substitutions pass the size check.
        duplicate = names.copy()
        duplicate[duplicate.index("5.raw")] = "5.err"
        # Check both changes with a matching external digest.
        for bad in (names[::-1], duplicate):
            self.seal(bad)
            with self.assertRaisesRegex(ValueError, "capture manifest"):
                self.read()
        # The fixed wire size rejects missing or appended entries before any replay.
        self.seal(names[:-1])
        with self.assertRaisesRegex(ValueError, "manifest pin"):
            self.read()
        self.seal(names + ["5.err"])
        with self.assertRaisesRegex(ValueError, "capture budget"):
            self.read()
        self.seal()
        wire = (self.root / "manifest").read_bytes()
        # Damage the version, a byte count and the final digest without changing length.
        for offset in (0, wire.index(b"stopped/db/log\0") + len(b"stopped/db/log\0"), -1):
            changed = bytearray(wire)
            changed[offset] ^= 1
            self.publish(changed)
            with self.assertRaisesRegex(ValueError, "capture manifest"):
                self.read()

    def test_budget_and_trace(self):
        """Enforce the cumulative budget at both journal and diagnostic boundaries."""
        with self.assertRaisesRegex(ValueError, "capture budget"):
            self.read(-1)
        with self.assertRaisesRegex(ValueError, "capture budget"):
            self.read(-sum(map(len, self.data.values())))
        (self.root / "5.err").write_bytes(b"other!")
        with self.assertRaisesRegex(ValueError, "capture manifest"):
            self.read()
        self.data["5.err"] = b"other!"
        old = self.digest
        self.seal()
        self.digest = old
        with self.assertRaisesRegex(ValueError, "manifest pin"):
            self.read()

    def test_isolation(self):
        """Require clean, closed owners and regular single-link diagnostics."""
        with (self.root / "partial/db/lock").open("rb") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.read()
        # A legacy archive in either inventory must never select another reader.
        for name in ("node.sqlite", "5/node.sqlite"):
            path = self.root / name
            path.touch()
            with self.assertRaises(ValueError):
                self.read()
            path.unlink()
        trace = self.root / "5.err"
        trace.unlink()
        # Never follow links or wait indefinitely on a special file.
        for install in (lambda: trace.symlink_to("5.raw"), lambda: os.link(self.root / "5.raw", trace),
                        lambda: os.mkfifo(trace)):
            install()
            with self.assertRaises((ValueError, OSError)):
                self.read()
            trace.unlink()


# Create the private fixture only for an explicit test run.
if __name__ == "__main__":
    unittest.main()
