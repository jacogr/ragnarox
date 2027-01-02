# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check receipt input lifetimes with disposable diagnostics and no signed execution."""

from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import receipts
import audit_replay


class ReceiptInputs(unittest.TestCase):
    """Keep row verification separate from the historical file boundary."""

    def setUp(self):
        """Install one head sample, empty event lists and three stand-in archives."""
        tmp = tempfile.TemporaryDirectory(dir=receipts.ROOT / "build")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        trace = receipts.TRACE.pack(10, 2, 0, *([bytes(32)] * 4))
        self.files = {"5.raw": trace, "5.err": trace, "shards.json": b"[]", "receipts.json": b"[]",
                      "lifecycle.json": b"[]", "layout": b"layout", "epoch": b"17",
                      "bundle": b"package", "report.json": b"{}"}
        self.rows = {}
        # Supply distinct phase rows without requiring any database or signing provider.
        for phase in ("stopped", "partial", "5"):
            (self.root / phase).mkdir()
            self.files[f"{phase}/node.sqlite"] = phase.encode()
            self.rows[phase] = {b"phase": phase.encode()}
        lines = []
        # Preserve the original two-column manifest, including an unrelated controller output.
        for name, data in self.files.items():
            (self.root / name).write_bytes(data)
            lines.append(f"{sha256(data).hexdigest()}  {name}\n")
        (self.root / "SHA256SUMS").write_text("".join(lines) + "unused  summary.json\n")

    def archive(self, directory, *, include_file):
        """Stub only the storage boundary and require the checked byte copy."""
        self.assertTrue(include_file)
        return self.rows[directory.name], (directory / "node.sqlite").read_bytes()

    def test_historical(self):
        """Retain the archive-only API, exact regression copies and checksum rejection."""
        copies = {}
        with patch.object(receipts, "read_stopped", self.archive):
            self.assertEqual(receipts.manifest(self.root, copies), self.rows)
            self.assertEqual(copies, self.files)
            (self.root / "5.err").write_bytes(b"replacement")
            with self.assertRaisesRegex(ValueError, "5.err"):
                receipts.replay(self.root, "3")

    def test_replaced_paths(self):
        """Detach all source paths immediately after verification, before replay."""
        with patch.object(receipts, "read_stopped", self.archive):
            archives, members = receipts.historical(self.root)
        # Replacing every path must leave both the frozen trace and the other inputs intact.
        for path in self.root.rglob("*"):
            # Only replace files, preserving the original directory structure.
            if path.is_file():
                path.unlink()
                path.write_bytes(b"replacement")
        self.assertEqual(archives, self.rows)
        self.assertEqual(dict(members), {k: v for k, v in self.files.items() if "/" not in k})
        self.assertEqual(receipts.raw_events(members), ([], [], [(10, 2)]))
        with self.assertRaises(TypeError):
            members["5.err"] = b"changed"
        with self.assertRaisesRegex(ValueError, "frozen trace"):
            receipts.replay_inputs(archives, {**members, "5.err": self.root / "5.err"}, "3")
        partial = dict(signing={240: "complete", 145: "absent"}, quorum_revision=None)
        # Stop at the final audit boundary to inspect its exact trace argument.
        with patch.object(receipts, "checkpoint", return_value=1), \
                patch.object(receipts, "checked", side_effect=[partial, ValueError("final probe")]) as checked:
            with self.assertRaisesRegex(ValueError, "final probe"):
                receipts.replay_inputs(archives, members, "3")
            checked.assert_called_with(self.rows["5"], "3", self.rows["partial"], self.files["5.err"])

    def test_trace_inputs(self):
        """Keep the original panel path API while allowing authenticated bytes and no trace."""
        path = self.root / "5.err"
        trace = self.files["5.err"]
        with patch.object(audit_replay, "inspect", return_value={}), patch.object(audit_replay, "replay") as run:
            # Empty bytes still need trace validation. Only None means absent.
            for source, expected in ((path, trace), (trace, trace), (b"", b""), (None, None)):
                audit_replay.checked({}, "3", None, source)
                run.assert_called_with({}, {}, "3", expected)


# Test only disposable input files on explicit invocation.
if __name__ == "__main__":
    unittest.main()
