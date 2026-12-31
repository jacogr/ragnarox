# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline restart regression checks using disposable public Tiny rows."""

import copy
import fcntl
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from checkpoint import BUILD
from packing import tree
from payload import natural
import restart
from restart import GENESIS, PROFILE, agreement, compare, digest, inspect, read_stopped, sealed

sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "validator"))
from edkeys import ed25519


def seal(body):
    """Emit the same archive envelope as catalog.seal."""
    return body + digest(body)


def fixture():
    """Build a minimal public anchor and a matching six-member roster."""
    keys = ed25519(6, b"")[0]
    roster = bytes([6]) + b"".join(bytes(32) + keys[i:i+32] + bytes(272) for i in range(0, 192, 32))
    key = bytes([8]) + bytes(30)
    root = tree({key: roster})[0]
    header = bytes(32) + root + bytes(233)
    anchor = digest(header)
    body = (b"RXB1" + PROFILE[:8] + anchor + root + natural(len(header)) + header + bytes(2)
            + struct.pack("<Q", 1) + key + natural(len(roster)) + roster)
    raw = seal(body)
    index = b"I" + bytes(8)
    catalog = b"RXM1" + PROFILE + struct.pack("<QQQ", 1, 2, 0) + anchor * 3 + bytes([1])
    rows = {b"M": seal(catalog), b"T": seal(bytes(8)), index: seal(index + anchor),
            b"H" + anchor: seal(root + raw[-32:] + header), b"B" + anchor: raw,
            b"RXN1": digest(b"RXN1" + bytes(1) + raw)}
    return rows, anchor, keys[:32], header + root


def voting(rows, anchor, signer, target):
    """Activate one round and reserve a completed prevote for the public key."""
    rnd = struct.pack("<QQ", 0, 1)
    authority = digest(b"test authority")
    active = anchor + rnd + authority
    journal = b"RXGJ" + struct.pack("<Q", 2)
    rows[journal] = seal(journal + bytes(40) + active + anchor + target[-32:] + bytes(1))
    rows[b"RXGF"] = seal(b"RXGF" + journal[4:] + rows[journal][-32:])
    rows[b"F"] = seal(b"RXGF1" + active)
    key = b"G" + signer + rnd + bytes([1])
    msg = b"RXGV1" + anchor + key[33:] + bytes(2) + target
    signature = ed25519(1, msg)[1]
    rows[key] = seal(b"RXR1" + key + anchor + authority + digest(msg) + signature)
    mark = b"W" + signer
    rows[mark] = seal(mark + key[33:] + struct.pack("<QB", 2, 1))
    return key, mark


class Restart(unittest.TestCase):
    """Exercise signed data, logical rollback and owner isolation."""

    def setUp(self):
        """Use a synthetic trust anchor only inside this isolated test."""
        self.rows, self.anchor, self.signer, self.target = fixture()
        self.addCleanup(setattr, restart, "GENESIS", GENESIS)
        restart.GENESIS = self.anchor

    def test_owner(self):
        """Fail on the directory lock before opening SQLite."""
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            # Hold the real platform lock while testing the independent reader.
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    read_stopped(Path(tmp))
            # Release the owner even when the exclusion assertion fails.
            finally:
                os.close(fd)

    def test_records(self):
        """Detect changed acceptance order, bad seals and changed node identity."""
        old = inspect(self.rows)
        compare(old, copy.deepcopy(old))
        changed = copy.deepcopy(old)
        changed["history"][self.anchor.hex()]["record"] = "changed"
        with self.assertRaisesRegex(ValueError, "commitment"):
            compare(old, changed)
        with self.assertRaisesRegex(ValueError, "identity"):
            inspect({**self.rows, b"RXN1": bytes(32)})
        with self.assertRaisesRegex(ValueError, "checksum"):
            inspect({**self.rows, b"T": bytes(40)})
        with self.assertRaisesRegex(ValueError, "missing completed"):
            inspect(self.rows, require_votes=True)

    def test_agreement(self):
        """Reject conflicts even when both copies individually retain their signing rows."""
        nodes = [dict(inspect(self.rows), position=i) for i in range(6)]
        nodes[0]["safety"]["signed"]["address"] = "first"
        nodes[1]["safety"]["signed"]["address"] = "first"
        self.assertEqual(agreement(nodes)["unique_votes"], 1)
        nodes[1]["safety"]["signed"]["address"] = "second"
        with self.assertRaisesRegex(ValueError, "conflict"):
            agreement(nodes)

    def test_local_backing(self):
        """One observed signature needs a completed response at its own address."""
        nodes = [dict(inspect(self.rows), position=i) for i in range(6)]
        suffix = struct.pack("<QQB", 0, 3, 1)
        address = (self.signer + suffix).hex()
        key = "47" + address
        gap = {self.signer.hex(): [[0, 3, 1]]}
        # A forwarded original can appear in both a proof and a peer ballot.
        for i in (1, 2):
            nodes[i]["safety"]["signed"][address] = "verified"
        self.assertEqual(restart.backing(nodes), gap)
        self.assertEqual(restart.missing(nodes), {})
        votes = nodes[0]["safety"]["votes"]
        votes[key] = ["binding", ""]
        votes["47" + (self.signer + suffix[:-1] + bytes([2])).hex()] = ["other phase", "done"]
        votes["47" + (bytes(32) + suffix).hex()] = ["other signer", "done"]
        self.assertEqual(restart.backing(nodes), gap)
        votes[key][1] = "done"
        self.assertEqual(restart.backing(nodes), {})
        self.assertTrue(restart.missing(nodes))

    def test_unchanged_signing(self):
        """Allow received evidence but refuse new reservations or signed responses."""
        old = inspect(self.rows)
        new = copy.deepcopy(old)
        new["safety"]["signed"]["peer"] = "received"
        restart.same_signing(old, new)
        # Both proposal and vote changes are forbidden in proof-only recovery.
        for name in ("votes", "proposals"):
            edits = new["safety"][name]
            edits["extra"] = ["bound", ""]
            with self.assertRaisesRegex(ValueError, "changed local"):
                restart.same_signing(old, new)
            prior = copy.deepcopy(new)
            edits["extra"][1] = "done"
            with self.assertRaisesRegex(ValueError, "changed local"):
                restart.same_signing(prior, new)
            del edits["extra"]
        new["safety"]["watermark"] = [0, 3, 1, 10, 0]
        with self.assertRaisesRegex(ValueError, "watermark"):
            restart.same_signing(old, new)

    def test_shortfall(self):
        """Detect a dropped prevote separately from a missing local signature."""
        nodes = [dict(inspect(self.rows), position=i) for i in range(6)]
        rnd = struct.pack("<QQ", 0, 2)
        # Each synthetic sender has both completed local phase records.
        for i, node in enumerate(nodes):
            # Populate both formal address spaces without constructing new signatures.
            for phase in (1, 2):
                key = b"G" + bytes([i]) * 32 + rnd + bytes([phase])
                node["safety"]["votes"][key.hex()] = ["binding", "response"]
                # Node five lacks two prevotes. All nodes have only four precommits.
                for j, receiver in enumerate(nodes):
                    absent = (phase == 1 and j == 5 and i < 2) or (phase == 2 and i >= 4)
                    # Add only delivered messages to the receiver index.
                    if not absent:
                        name = b"L" + rnd + struct.pack("<HB", i + 6 * (phase - 1), 0)
                        receiver["safety"]["ballots"][name.hex()] = "message"
        report = agreement(nodes)
        self.assertEqual(report["below_threshold"][5], [[2, 1, 4], [2, 2, 4]])
        self.assertEqual(report["below_threshold"][0], [[2, 2, 4]])
        self.assertIn([2, 1, 0], report["missing"][5])

    def test_proposal(self):
        """Refuse an altered extrinsic even with an identical signed header and fresh seal."""
        root = self.target[-32:]
        slot = struct.pack("<I", 1)
        header = self.anchor + root + bytes(32) + slot + bytes(197)
        target = digest(header)
        wire = header + b"actual"
        state = sealed(self.rows[b"B" + self.anchor])[76+len(natural(297))+297+2:]
        body = (b"RXB1" + PROFILE[:8] + target + root + natural(len(wire)) + wire
                + natural(32) + bytes(32) + bytes(1) + state)
        raw = seal(body)
        self.rows[b"B" + target] = raw
        self.rows[b"H" + target] = seal(root + raw[-32:] + header)
        index = b"I" + struct.pack("<Q", 1)
        self.rows[index] = seal(index + target)
        self.rows[b"M"] = seal(b"RXM1" + PROFILE + struct.pack("<QQQ", 2, 2, 0)
                               + self.anchor + target + self.anchor + bytes(1))
        key = b"P" + bytes(32) + slot
        binding = b"RXR1" + key + struct.pack("<Q", 1) + self.anchor + root + digest(header[:-96])
        self.rows[key] = seal(binding + wire)
        self.assertEqual(len(inspect(self.rows)["safety"]["proposals"]), 1)
        self.rows[key] = seal(binding + header + b"wrong")
        with self.assertRaisesRegex(ValueError, "unmatched completed proposal"):
            inspect(self.rows)

    def test_detached(self):
        """Require both selector and journal even without the explicit voting flag."""
        self.assertFalse(inspect(self.rows)["safety"]["cursor"])
        voting(self.rows, self.anchor, self.signer, self.target)
        detached = dict(self.rows)
        del detached[b"F"]
        with self.assertRaisesRegex(ValueError, "detached"):
            inspect(detached)
        del self.rows[b"RXGF"]
        del self.rows[b"RXGJ" + struct.pack("<Q", 2)]
        with self.assertRaisesRegex(ValueError, "detached"):
            inspect(self.rows)

    def test_votes(self):
        """Verify public signatures, pending completion and irreversible outcomes."""
        key, mark = voting(self.rows, self.anchor, self.signer, self.target)
        unsigned = sealed(self.rows[key])[:-64]
        pending = inspect({**self.rows, key: seal(unsigned), mark: seal(sealed(self.rows[mark])[:-1] + bytes(1))})
        # Both native verifier builds must accept the identical signed fixture.
        for level in ("0", "3"):
            complete = inspect(self.rows, level, True)
            compare(pending, complete)
            with self.assertRaisesRegex(ValueError, "lost signed|response"):
                compare(complete, pending)
            missing = dict(self.rows)
            del missing[mark]
            with self.assertRaisesRegex(ValueError, "watermark"):
                inspect(missing, level, True)
            with self.assertRaisesRegex(ValueError, "signature"):
                inspect({**self.rows, key: seal(unsigned + bytes(64))}, level)
        with self.assertRaisesRegex(ValueError, "watermark"):
            inspect({**self.rows, key: seal(unsigned)})
        with self.assertRaisesRegex(ValueError, "vote target"):
            inspect({**self.rows, key: seal(unsigned[:-32] + bytes(96))})
        with self.assertRaisesRegex(ValueError, "journal"):
            inspect({**self.rows, b"RXGF": seal(b"RXGF" + bytes(40))})


# Keep compiler-backed checks outside the fast tests.
if __name__ == "__main__":
    unittest.main()
