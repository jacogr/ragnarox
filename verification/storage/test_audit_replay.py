# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Structural audit checks. Signed records are exercised by the stopped panel."""

import struct
import unittest
from unittest.mock import Mock, patch

import audit_replay as audit
from audit_panel import outcome


def seal(data):
    """Use a valid outer seal even on intentionally inconsistent rows."""
    return data + audit.digest(data)


KEYS = [bytes([i]) * 32 for i in range(6)]
BODY = bytes(4) + b"\1\0\1" + audit.REPORT + bytes(64)
PREFIX = b"NAE1" + audit.TARGET
SCOPE = b"NAS1" + KEYS[0] + bytes([240]) + audit.TARGET


def events(*bodies, peer=5):
    """Supply the forwarding identity separately from the original signer."""
    rows = {}
    # Use distinct revisions for each observation.
    for index, body in enumerate(bodies):
        key = PREFIX + struct.pack("<H", index)
        kind = 240 if body.startswith(b"RXAA1") else 145
        meta = struct.pack("<QQ32sBI", 38 + index, 18, KEYS[peer], kind, len(body))
        rows[key] = seal(b"RXE1" + key + meta + body)
        head = struct.pack("<HQ", index + 1, 38 + index) + audit.digest(rows[key])
        rows[audit.COUNT] = seal(b"RXC1" + audit.COUNT + head)
    return rows


class AuditReplay(unittest.TestCase):
    """Exercise the envelope and replay invariants independently of proof generation."""

    def replay(self, rows):
        """Isolate log structure from the linked verifier in this synthetic fixture."""
        with patch.object(audit, "verify_all") as signatures:
            result = audit.observations(rows, 65, 0, KEYS, b"suffix", self.fail, "3")
            signatures.assert_called_once()
            self.assertEqual(signatures.call_args.args[0][0], (KEYS[1], audit.VALID, bytes(64)))
            return result

    def test_relay_and_signs(self):
        """A relayed judgment needs no prior announcement and both signs survive."""
        negative = BODY[:6] + b"\0suffix" + BODY[7:]
        seen, local, revisions = self.replay(events(BODY, negative))
        self.assertEqual((local, revisions), ({}, [38, 39]))
        status = audit.tally(seen)
        self.assertEqual(status["conflicts"], [1])
        self.assertTrue(status["mandatory"])
        self.assertFalse(status["disregard"])
        seen[2, b"jam_invalid" + audit.REPORT] = 40
        self.assertTrue(audit.tally(seen)["disregard"])

    def test_local_order(self):
        """Check signer order independently of transport and of later duties."""
        duty = b"RXAA1" + audit.TARGET + bytes([1]) + bytes(164)
        with self.assertRaisesRegex(ValueError, "local judgment without duty"):
            audit.observations(events(BODY, duty, peer=1), 65, 1, KEYS, b"", self.fail, "3")
        with patch.object(audit, "verify_all"):
            validate = Mock()
            _, local, _ = audit.observations(events(duty, BODY, peer=1), 65, 1, KEYS, b"", validate, "3")
            self.assertEqual(local, {240: duty, 145: BODY})
            seen, local, _ = audit.observations(events(BODY, duty), 65, 0, KEYS, b"", validate, "3")
            self.assertEqual(local, {})
            self.assertLess(seen[1, audit.VALID], seen[1, audit.ANNOUNCE])

    def test_peer_attribution(self):
        """Reseal non-tail rows without changing the signed statement or head."""
        duty = b"RXAA1" + audit.TARGET + bytes([1]) + bytes(164)
        other = BODY[:4] + bytes([2]) + BODY[5:]
        # Keep a later remote statement so the edited row never binds the tail.
        for index in (0, 1):
            key = PREFIX + struct.pack("<H", index)
            # Owner zero receives both statements from a relay. Owner one publishes locally.
            for owner, peer in ((0, 5), (1, 1)):
                rows = events(duty, BODY, other, peer=5)
                local = events(duty, BODY, peer=peer)
                rows.update({k: v for k, v in local.items() if k != audit.COUNT})
                with patch.object(audit, "verify_all"):
                    audit.observations(rows, 65, owner, KEYS, b"", Mock(), "3")
                raw = audit.sealed(rows[key])
                rows[key] = seal(raw[:58] + KEYS[0] + raw[90:])
                with self.assertRaisesRegex(ValueError, "local peer"):
                    audit.observations(rows, 65, owner, KEYS, b"", Mock(), "3")

    def test_gap_duplicate_and_tail(self):
        """A detached count, missing prefix or repeated sign cannot add a voter."""
        rows = events(BODY, BODY)
        with self.assertRaisesRegex(ValueError, "duplicate evidence"):
            self.replay(rows)
        del rows[PREFIX + bytes(2)]
        with self.assertRaisesRegex(ValueError, "missing event"):
            self.replay(rows)
        rows = events(BODY)
        rows[audit.COUNT] = seal(rows[audit.COUNT][:50] + bytes(32))
        with self.assertRaisesRegex(ValueError, "evidence head"):
            self.replay(rows)
        del rows[audit.COUNT]
        with self.assertRaisesRegex(ValueError, "detached"):
            self.replay(rows)

    def test_scope(self):
        """Reject wrong epoch, signer, report and support before signature admission."""
        # Keep the outer framing and tail binding valid for each wrong body.
        for body in (b"\1" + BODY[1:], bytes(4) + b"\6" + BODY[5:], BODY[:7] + bytes(96),
                     BODY[:6] + b"\0wrong" + BODY[7:], BODY + bytes(1)):
            with self.assertRaises(ValueError):
                self.replay(events(body))
        with self.assertRaisesRegex(ValueError, "announcement scope"):
            audit.statement(240, b"RXAA1" + bytes(197), 18, b"", self.fail)

    def test_pending(self):
        """A restart must preserve an unresolved intent without supplying a response."""
        payload = b"RXR1" + SCOPE + audit.digest(audit.ANNOUNCE)
        pending = {SCOPE: seal(payload)}
        self.assertEqual(audit.reservations(pending, KEYS[0], {}), {240: "pending", 145: "absent"})
        audit.retained(pending, pending)
        with self.assertRaisesRegex(ValueError, "prefix"):
            audit.retained(pending, {})
        with self.assertRaisesRegex(ValueError, "prefix"):
            audit.retained(pending, {SCOPE: seal(payload + BODY)})
        with self.assertRaisesRegex(ValueError, "completion"):
            audit.reservations(pending, KEYS[0], {240: BODY})
        with self.assertRaisesRegex(ValueError, "missing"):
            audit.reservations({}, KEYS[0], {240: BODY})

    def test_pending_owner(self):
        """The sixth validator may finalize with an unresolved signing intent."""
        result = dict(owner=5, duties=list(range(5)), positives=list(range(5)), negatives=[],
                      signing={240: "pending", 145: "absent"}, best=audit.TARGET.hex(),
                      finalized=audit.TARGET.hex(), quorum_revision=40, first_observed_selection=41,
                      first_observed_final=55, final_revision=55)
        outcome("pending", result, bytes(32))
        with self.assertRaisesRegex(ValueError, "signing state"):
            outcome("pending", dict(result, signing={240: "complete", 145: "absent"}), bytes(32))
        with self.assertRaisesRegex(ValueError, "decision order"):
            outcome("pending", dict(result, first_observed_selection=55), bytes(32))

    def test_unavailable_work(self):
        """A missing or mismatched bundle cannot support either judgment sign."""
        parent = bytes(32)
        result = dict(owner=0, duties=list(range(6)), positives=[], negatives=[],
                      signing={240: "complete", 145: "absent"}, best=parent.hex(),
                      finalized=parent.hex(), quorum_revision=None, first_observed_selection=None,
                      first_observed_final=None, final_revision=None)
        # Both controls yield the same stopped evidence.
        for case in ("missing", "mismatch"):
            outcome(case, result, parent)
            with self.assertRaisesRegex(ValueError, "judgment set"):
                outcome(case, dict(result, negatives=[2]), parent)

    def test_threshold(self):
        """No announcement or four-voter subset establishes a ready tranche."""
        seen = {(i, audit.VALID): 40 + i for i in range(4)}
        seen[5, audit.ANNOUNCE] = 44
        self.assertIsNone(audit.tally(seen)["quorum_revision"])
        seen[4, audit.VALID] = 45
        self.assertEqual(audit.tally(seen)["quorum_revision"], 45)

    def test_samples(self):
        """Require observed selection after quorum and match the durable finality journal."""
        parent = bytes(32)
        selected = audit.TRACE.pack(1, 46, 5, audit.TARGET, parent, audit.TARGET, audit.ROOT)
        args = parent, [40, 41, 42, 43, 45], {"revision": 65}
        journal = [(2, parent), (59, audit.TARGET)]
        self.assertEqual(audit.observed(selected, *args, 45, journal)["first_observed_selection"], 46)
        earlier = bytes([1]) * 32
        initial = audit.TRACE.pack(0, 35, 0, parent, earlier, audit.TARGET, audit.ROOT)
        timeline = [(17, earlier), (44, parent), (59, audit.TARGET)]
        observed = audit.observed(initial + selected, *args, 45, timeline)
        self.assertEqual(observed["first_observed_selection"], 46)
        self.assertIsNone(observed["first_observed_final"])
        with self.assertRaisesRegex(ValueError, "trace finality"):
            audit.observed(initial, *args, 45, journal)
        with self.assertRaisesRegex(ValueError, "early selection"):
            audit.observed(selected, *args, None, journal)
        with self.assertRaisesRegex(ValueError, "trace finality"):
            audit.observed(selected, *args, 45, [(46, audit.TARGET)])
        with self.assertRaisesRegex(ValueError, "trace evidence"):
            audit.observed(selected, parent, [], {"revision": 65}, 45, journal)


# Keep the fixture helpers importable without executing the suite.
if __name__ == "__main__":
    unittest.main()
