# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline restart regression checks using disposable public Tiny rows."""

import copy
import fcntl
import json
from functools import partial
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
from restart import PROFILE, agreement, compare, digest, inspect, read_stopped, sealed

sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "validator"))
from edkeys import ed25519, ed25519_batch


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


def rotate(rows, anchor, initial):
    """Finalize a synthetic permutation with five outgoing signatures in both phases."""
    keys = ed25519(6, b"")[0]
    ordered = keys[32:64] + keys[:32] + keys[64:]
    roster = bytes([6]) + b"".join(bytes(32) + ordered[i:i+32] + bytes(272) for i in range(0, 192, 32))
    chapter = bytes([8]) + bytes(30)
    root = tree({chapter: roster})[0]
    header = anchor + initial[-32:] + bytes(32) + struct.pack("<I", 24) + bytes(197)
    target = digest(header)
    wire = header + bytes(7)
    body = (b"RXB1" + PROFILE[:8] + target + root + natural(len(wire)) + wire
            + natural(32) + bytes(33) + struct.pack("<Q", 1) + chapter + natural(len(roster)) + roster)
    rows[b"B" + target] = seal(body)
    rows[b"H" + target] = seal(root + digest(body) + header)
    index = b"I" + struct.pack("<Q", 1)
    rows[index] = seal(index + target)
    rows[b"M"] = seal(b"RXM1" + PROFILE + struct.pack("<QQQ", 2, 4, 0) + anchor + target * 2 + bytes([1]))
    start = b"RXGJ" + struct.pack("<Q", 2)
    first = digest(b"RXGA1" + anchor + bytes(8) + anchor + initial[-32:] + bytes([6, 0]) + keys)
    rows[start] = seal(start + bytes(40) + anchor + struct.pack("<QQ", 0, 1) + first + anchor + initial[-32:] + bytes(1))
    jump = b"RXGJ" + struct.pack("<Q", 3)
    rnd = struct.pack("<QQ", 0, 2)
    proof = b"RXGC1" + anchor + rnd + anchor + initial[-32:] + target + root
    # The outgoing voters sign the change block in the original order.
    for phase in (1, 2):
        prefix = b"RXGV1" + anchor + rnd + bytes([phase])
        messages = [prefix + struct.pack("<H", i) + header + root for i in range(5)]
        signatures = ed25519_batch(messages)[1]
        proof += struct.pack("<H", 5)
        # Each compressed entry names one original voter and its exact target.
        for i in range(5):
            proof += struct.pack("<H", i) + target + root + signatures[64*i:64*i+64]
    authority = digest(b"RXGA1" + anchor + struct.pack("<Q", 1) + target + root + bytes([6, 0]) + ordered)
    active = anchor + struct.pack("<QQ", 1, 1) + authority
    rows[jump] = seal(jump + start[4:] + rows[start][-32:] + active + target + root + bytes([3]) + proof)
    rows[b"RXGF"] = seal(b"RXGF" + jump[4:] + rows[jump][-32:])
    rows[b"F"] = seal(b"RXGF1" + active)
    return header + root, authority, ordered


class Restart(unittest.TestCase):
    """Exercise signed data, logical rollback and owner isolation."""

    def setUp(self):
        """Use a synthetic trust anchor only inside this isolated test."""
        self.rows, self.anchor, self.signer, self.target = fixture()
        self.inspect = partial(inspect, expected_genesis=self.anchor)

    def test_rotation(self):
        """Keep the original signer, move its vote to position one and check both sets."""
        target, authority, ordered = rotate(self.rows, self.anchor, self.target)
        rnd = struct.pack("<QQ", 1, 1)
        key = b"G" + self.signer + rnd + bytes([1])
        prefix = b"RXGV1" + self.anchor + key[33:]
        msg = prefix + bytes([1, 0]) + target
        signature = ed25519(1, msg)[1]
        binding = b"RXR1" + key + self.anchor + authority
        self.rows[key] = seal(binding + digest(msg) + signature)
        mark = b"W" + self.signer
        self.rows[mark] = seal(mark + key[33:] + struct.pack("<QB", 4, 1))
        manifest = b"L" + rnd
        address = manifest + bytes([1, 0, 0])
        self.rows[manifest] = seal(manifest + digest(self.anchor + ordered) + bytes([0, 1]) + bytes(10))
        self.rows[address] = msg + signature
        with self.assertRaisesRegex(ValueError, "unsupported voting set"):
            self.inspect(self.rows)
        node = self.inspect(self.rows, rotating=True, require_votes=True)
        self.assertEqual(node["rosters"][1], [1, 0, 2, 3, 4, 5])
        self.assertEqual(node["safety"]["checked"], 12)
        saved = json.loads(json.dumps(node))
        compare(node, saved)
        self.assertFalse(restart.missing([node, saved]))
        # Before the handoff the watermark can refer only to the original selector.
        for revision in (1, 2):
            early = seal(mark + key[33:] + struct.pack("<QB", revision, 1))
            with self.assertRaisesRegex(ValueError, "watermark selector"):
                self.inspect({**self.rows, mark: early}, rotating=True)
        # Re-signing under the old numeric position cannot authorize this reservation.
        stale = prefix + bytes(2) + target
        with self.assertRaisesRegex(ValueError, "vote target"):
            self.inspect({**self.rows, key: seal(binding + digest(stale) + ed25519(1, stale)[1])}, rotating=True)
        with self.assertRaisesRegex(ValueError, "vote signature"):
            self.inspect({**self.rows, address: msg + ed25519(1, msg, first=1)[1]}, rotating=True)
        with self.assertRaisesRegex(ValueError, "historical authority"):
            self.inspect({**self.rows, key: seal(binding[:-32] + bytes(32) + digest(msg) + signature)}, rotating=True)

    def test_skipped_reservation(self):
        """Valid signatures in skipped or never-opened rounds cannot be local G records."""
        target, _, _ = rotate(self.rows, self.anchor, self.target)
        authority = self.rows[b"RXGJ" + struct.pack("<Q", 2)][100:132]
        mark = b"W" + self.signer
        # The proof refers to round two but its recipient only opened round one.
        for rnd in (2, 999):
            key = b"G" + self.signer + struct.pack("<QQB", 0, rnd, 1)
            msg = b"RXGV1" + self.anchor + key[33:] + bytes(2) + target
            self.rows[key] = seal(b"RXR1" + key + self.anchor + authority + digest(msg) + ed25519(1, msg)[1])
            self.rows[mark] = seal(mark + key[33:] + struct.pack("<QB", 4, 1))
            with self.assertRaisesRegex(ValueError, "vote cursor"):
                self.inspect(self.rows, rotating=True, require_votes=True)
            del self.rows[key]

    def test_set_shortfall(self):
        """Never pool the same round and phase across two different voting sets."""
        node = self.inspect(self.rows, rotating=True)
        votes = node["safety"]["ballots"]
        # Three signatures in each set still fall short of either threshold.
        for voter in range(6):
            votes[(b"L" + struct.pack("<QQHB", voter // 3, 1, voter, 0)).hex()] = "seen"
        self.assertEqual(restart.shortfalls([node])[0], [[0, 1, 1, 3], [0, 1, 2, 0], [1, 1, 1, 3], [1, 1, 2, 0]])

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
        old = self.inspect(self.rows)
        compare(old, copy.deepcopy(old))
        changed = copy.deepcopy(old)
        changed["history"][self.anchor.hex()]["record"] = "changed"
        with self.assertRaisesRegex(ValueError, "commitment"):
            compare(old, changed)
        with self.assertRaisesRegex(ValueError, "identity"):
            self.inspect({**self.rows, b"RXN1": bytes(32)})
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.inspect({**self.rows, b"T": bytes(40)})
        with self.assertRaisesRegex(ValueError, "missing completed"):
            self.inspect(self.rows, require_votes=True)

    def test_agreement(self):
        """Reject conflicts even when both copies individually retain their signing rows."""
        nodes = [dict(self.inspect(self.rows), position=i) for i in range(6)]
        nodes[0]["safety"]["signed"]["address"] = "first"
        nodes[1]["safety"]["signed"]["address"] = "first"
        self.assertEqual(agreement(nodes)["unique_votes"], 1)
        nodes[1]["safety"]["signed"]["address"] = "second"
        with self.assertRaisesRegex(ValueError, "conflict"):
            agreement(nodes)

    def test_local_backing(self):
        """One observed signature needs a completed response at its own address."""
        nodes = [dict(self.inspect(self.rows), position=i) for i in range(6)]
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
        old = self.inspect(self.rows)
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
        nodes = [dict(self.inspect(self.rows), position=i) for i in range(6)]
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
        self.assertEqual(len(self.inspect(self.rows)["safety"]["proposals"]), 1)
        self.rows[key] = seal(binding + header + b"wrong")
        with self.assertRaisesRegex(ValueError, "unmatched completed proposal"):
            self.inspect(self.rows)

    def test_detached(self):
        """Require both selector and journal even without the explicit voting flag."""
        self.assertFalse(self.inspect(self.rows)["safety"]["cursor"])
        voting(self.rows, self.anchor, self.signer, self.target)
        detached = dict(self.rows)
        del detached[b"F"]
        with self.assertRaisesRegex(ValueError, "detached"):
            self.inspect(detached)
        del self.rows[b"RXGF"]
        del self.rows[b"RXGJ" + struct.pack("<Q", 2)]
        with self.assertRaisesRegex(ValueError, "detached"):
            self.inspect(self.rows)

    def test_votes(self):
        """Verify public signatures, pending completion and irreversible outcomes."""
        key, mark = voting(self.rows, self.anchor, self.signer, self.target)
        unsigned = sealed(self.rows[key])[:-64]
        pending = self.inspect({**self.rows, key: seal(unsigned), mark: seal(sealed(self.rows[mark])[:-1] + bytes(1))})
        # Both native verifier builds must accept the identical signed fixture.
        for level in ("0", "3"):
            complete = self.inspect(self.rows, level, True)
            compare(pending, complete)
            with self.assertRaisesRegex(ValueError, "lost signed|response"):
                compare(complete, pending)
            missing = dict(self.rows)
            del missing[mark]
            with self.assertRaisesRegex(ValueError, "watermark"):
                self.inspect(missing, level, True)
            with self.assertRaisesRegex(ValueError, "signature"):
                self.inspect({**self.rows, key: seal(unsigned + bytes(64))}, level)
        with self.assertRaisesRegex(ValueError, "watermark"):
            self.inspect({**self.rows, key: seal(unsigned)})
        with self.assertRaisesRegex(ValueError, "vote target"):
            self.inspect({**self.rows, key: seal(unsigned[:-32] + bytes(96))})
        with self.assertRaisesRegex(ValueError, "journal"):
            self.inspect({**self.rows, b"RXGF": seal(b"RXGF" + bytes(40))})


# Keep compiler-backed checks outside the fast tests.
if __name__ == "__main__":
    unittest.main()
