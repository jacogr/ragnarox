# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent Tiny fork and public-key signing coordinator fixtures."""

import ctypes as c
from contextlib import closing
from functools import cache
from hashlib import blake2b
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

from vote import ROOT, views, message, build_library
from edkeys import ed25519

HERE = Path(__file__).resolve().parent
sys.path.insert(1, str(ROOT / "verification/chain"))
from signed import commitment


def digest(data):
    """Hash exact header or state bytes independently of the native code."""
    return blake2b(data, digest_size=32).digest()


KEYS = ed25519(6, b"")[0]
# Structural BLS fields have distinct bytes at every position. They are
# decoder inputs only. No signing or enrollment uses these synthetic keys.
ROSTERS = []
HISTORIES = []
# OpenSSL Keccak-256 of ASCII peak followed by octets 0 through 63.
BELT = bytes.fromhex("ef40ec5ce7167a71a56697757bd4ccdec43eb8485d09928ced272976c9a7b733")
PEAKS = [bytes(32), BELT, bytes([2])*32, BELT, bytes([4])*32]
CHAPTERS = []
ROOTS = []
HEADERS = []


def configure(key, keys=KEYS):
    """Build fresh independent roots and votes for a supplied BLS key source."""
    global FIELDS
    signed.cache_clear()
    # Retain no targets or roster views from a prior fixture.
    for values in (HEADERS, ROOTS, CHAPTERS, ROSTERS, HISTORIES):
        values.clear()
    # The changed electorate swaps two positions, retaining all six identities.
    for slot, parent in enumerate((0, 0, 0, 1, 3)):
        positions = range(6) if slot < 3 else (0, 2, 1, 3, 4, 5)
        roster = [key(slot, i) for i in positions]
        ROSTERS.append(b"".join(roster))
        chapter = bytes([6]) + b"".join(bytes(32) + keys[i*32:i*32+32] + bls + bytes(128)
                                        for i, bls in zip(positions, roster))
        CHAPTERS.append(chapter)
        prefix = digest(HEADERS[parent]) + ROOTS[parent] if slot else bytes(64)
        HEADERS.append(prefix + bytes(32) + struct.pack("<I", slot) + bytes(197))
        # Slots one and three have equal superpeaks with different belts and keys.
        belt = b"\x02\x01" + bytes(range(32)) + b"\x01" + bytes(range(32, 64)) if slot == 3 else b"\x01\x01" + PEAKS[slot]
        record = digest(HEADERS[-1]) + PEAKS[slot] + bytes(32) + struct.pack("<I", slot) + bytes(1)
        history = b"\x01" + record + belt if slot else bytes(2)
        HISTORIES.append(history)
        ROOTS.append(commitment([(bytes([3]) + bytes(30), history), (bytes([8]) + bytes(30), chapter)]))
    FIELDS = views(*(v for i, h in enumerate(HEADERS)
                     for v in (h + (bytes(8) if i else b""), ROOTS[i], CHAPTERS[i], HISTORIES[i])))


@cache
def signed(voter, phase=1, target=3, *, number=1, election=0, alternate=False):
    """Produce one signed statement from a public test identity."""
    key = (0, 2, 1, 3, 4, 5)[voter] if election else voter
    raw = message(digest(HEADERS[0]), election, number, phase, voter,
                  HEADERS[target], bytes(32) if alternate else ROOTS[target])
    return raw + ed25519(1, raw, first=key)[1]


def fixture_key(slot, index):
    """Provide distinct structural BLS bytes for each entry."""
    return bytes([16*slot + index + 1])*144


configure(fixture_key)


class Output(c.Structure):
    """Preserve embedded zeros when borrowing returned payloads."""

    _fields_ = [("data", c.c_void_p), ("length", c.c_uint64)]

    def read(self):
        """Copy the exact result before another native call."""
        return c.string_at(self.data, self.length)


def bind(image):
    """Bind the opaque native coordinator fixture once per image."""
    ptr, size, data = c.c_void_p, c.c_uint64, c.c_char_p
    image.rx_live_size.restype = size
    # Keep signing and delivery independent.
    for name, result, args in (
        ("open", c.c_bool, [data, size, ptr, c.c_bool]),
        ("build", c.c_bool, [ptr]),
        ("view", c.c_bool, [c.c_int64, c.c_int64, c.c_bool]),
        ("delayed", c.c_int64, [size, size, size]),
        ("apply_target", c.c_int64, [c.c_uint8, size, data, size, size]),
        ("apply", c.c_int64, [c.c_uint8, size, data, size]),
        ("next", c.c_int64, [size, c.c_uint8, ptr]),
        ("segment", c.c_int64, [size, c.c_uint8, ptr, size]),
        ("missing", c.c_bool, []),
        ("pair", c.c_bool, [size, c.c_bool]),
        ("status", c.c_bool, [size, size, size]),
        ("close", c.c_bool, []),
        ("vote", c.c_bool, [data, size]),
        ("begin", c.c_int64, [size, c.c_uint8, size, ptr]),
        ("record", c.c_bool, [size, size, data, size]),
        ("release", c.c_int64, [size, ptr]),
    ):
        fn = getattr(image, "rx_live_" + name)
        fn.argtypes = [ptr, *args]
        fn.restype = result


def require(ok, label):
    """Keep checks enabled under optimized Python."""
    # Report the exact rejected operation.
    if not ok:
        raise ValueError(label)


class Voter:
    """One local writer with its own volatile queue and durable store."""

    def __init__(self, image, path, start=True):
        """Keep all backing storage alive through the session."""
        self.lib = image
        self.path = bytes(path)
        self.obj = (c.c_uint64 * ((image.rx_live_size() + 7) // 8))()
        require(image.rx_live_open(self.obj, self.path, len(self.path)+1, FIELDS, start), "open")
        self.output = Output()

    def close(self):
        """Drop all in-memory decisions and queued bytes."""
        require(self.lib.rx_live_close(self.obj), "close")

    def reopen(self):
        """Rebuild the fixture with a fresh SQLite connection and cursor."""
        self.close()
        return Voter(self.lib, self.path, False)

    def send(self, wire, expected=True):
        """Queue during signing and otherwise retain immediately."""
        require(self.lib.rx_live_vote(self.obj, wire, len(wire)) == expected, "delivery")

    def begin(self, voter, phase=1, target=3, *, prior=None, refused=False, election=0, number=1):
        """Verify the exact message returned by a successful reservation."""
        hint = target if prior is None else prior
        token = self.lib.rx_live_begin(self.obj, voter, phase, hint, c.byref(self.output))
        # A refusal must be explicit, never a setup error.
        if refused:
            require(token == 0, "unexpected signing right")
            return
        self.wire = signed(voter, phase, target, election=election, number=number)
        require(token > 0 and self.output.read() == self.wire[:-64], "request")
        self.token = token
        self.prior = hint

    def record(self, now=11, *, valid=True, expected=True):
        """Return a supplied signature before, at or after the deadline."""
        reply = self.wire[-64:] if valid else bytes(64)
        require(self.lib.rx_live_record(self.obj, self.token, now, reply, 64) == expected, "response")

    def apply(self, mode, wire=b"", expected=True, voter=0, precommit=3):
        """Apply an ordinary step, standalone commit or catch-up."""
        result = self.lib.rx_live_apply_target(self.obj, mode, voter, wire, len(wire), precommit)
        require(result == int(expected), "application")

    def delayed(self, expected, *, election=0, number=1, capacity=4096):
        """Distinguish no decision, commit, handoff, failure and busy signer."""
        result = self.lib.rx_live_delayed(self.obj, election, number, capacity)
        require(result == expected, f"delayed {election}/{number} returned {result}, expected {expected}")

    def next_block(self, cursor, index=None, *, fault=0, refused=False):
        """Compare every byte of the message, target and six BLS positions."""
        i = index or 0
        fields = views(HEADERS[i], digest(HEADERS[i]), ROOTS[i], b"jam_beefy" + PEAKS[i], ROSTERS[i])
        result = self.lib.rx_live_next(self.obj, cursor, fault, fields)
        require(result == (-1 if refused else int(index is not None)), "finalized posterior")

    def segment(self, cursor, expected, capacity=5, fault=0):
        """Check exact indices and untouched slots on refusal or short output."""
        slots = (c.c_int64 * 5)(*([-7] * 5))
        n = self.lib.rx_live_segment(self.obj, cursor, fault, slots, capacity)
        require(n == (-1 if expected is None else len(expected)), "segment length")
        indices = expected or []
        require(list(slots) == indices + [-7] * (5 - len(indices)), "segment contents")

    def status(self, anchor, election, number):
        """Compare every public part of the durable selector."""
        require(self.lib.rx_live_status(self.obj, anchor, election, number), "cursor")

    def release(self, expected=True):
        """Drain the queue and compare the exact released envelope."""
        result = self.lib.rx_live_release(self.obj, self.prior, c.byref(self.output))
        require(result == int(expected), "release status")
        # A suppressed response must not be used by the caller.
        if expected:
            require(self.output.read() == self.wire, "released wire")


def target(index):
    """Frame the full signed identity and posterior for a compact proof."""
    return digest(HEADERS[index]) + ROOTS[index]


def packet(number=1, jump=False, head=3, pair=False, first=0, *, election=0):
    """Encode independently signed compact evidence in position order."""
    prefix = (b"RXGC1" if jump else b"RXGJ1") + digest(HEADERS[0])
    prefix += struct.pack("<QQ", election, number) + target(3 if election else 0) + target(head)
    # Catch-up carries both phases.
    for phase in ((1, 2) if jump else (2,)):
        doubled = pair and phase == 2
        prefix += struct.pack("<H", 5 + int(doubled))
        # The alternate root sorts first among the two position-zero targets.
        if doubled:
            alternate = signed(0, phase, head, number=number, election=election, alternate=True)
            prefix += bytes(2) + digest(HEADERS[head]) + bytes(32) + alternate[-64:]
        # Each index signs the same block under its own domain.
        for index in range(first, first + 5):
            vote = signed(index, phase, head, number=number, election=election)
            prefix += struct.pack("<H", index) + target(head) + vote[-64:]
    return prefix


def network(image, directory):
    """Five independent writers exchange only the released RXGV1 wires."""
    voters = [Voter(image, directory / f"writer-{i}") for i in range(5)]
    # Each signer waits for a verified previous step before precommitting.
    for phase in (1, 2):
        messages = []
        # Every writer has a separate selector and reservation database.
        for index, v in enumerate(voters):
            v.begin(index, phase)
            v.record()
            v.release()
            messages.append(v.output.read())
        # Vary the delivery order and repeat one statement at each node.
        for index, v in enumerate(voters):
            order = messages[index:] + messages[:index]
            # Deliver the full verified cohort to every observer.
            for wire in reversed(order + order[:1]):
                v.send(wire)
    # All independent candidates must reproduce the same exact proof.
    for v in voters:
        require(image.rx_live_build(v.obj, c.byref(v.output)), "proof construction")
        require(v.output.read() == packet(), "independent justification")
    # All nodes independently check their own durable precommit step.
    for index, v in enumerate(voters):
        v.apply(2, packet(), voter=index)
        voters[index] = v.reopen()
        voters[index].status(3, 1, 1)
    # No writer leaves a connection open.
    for v in voters:
        v.close()


def stored_rows(v):
    """Read the whole committed store between native calls, including after close."""
    uri = Path(v.path.decode()).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return dict(db.execute("select k,v from rx"))


def split_delivery(image, directory, right):
    """Gate released ballots by identity in each phase of a six-position election."""
    left = (0, 1, 2)
    pins = left + right
    label = f"3+{len(right)}"
    writers = {i: Voter(image, directory / f"split-{label}-{i}") for i in pins}
    released = {}
    retained = {i: {} for i in pins}
    proofs = {}

    def send(i, phase, sources):
        """Use only the original signer's copied release, including local delivery."""
        # Index each phase by the original voter even when only five writers participate.
        for j in sources:
            wire = released[phase, j]
            writers[i].send(wire)
            slot = (phase - 1) * 6 + j
            retained[i][b"L" + struct.pack("<QQHB", 0, 1, slot, 0)] = wire

    def barrier(i, phase, sources):
        """Check exact durable voters, signing rights and the reconstructed round."""
        v = writers[i]
        context = f"{label} writer {i} phase {phase} sources {sources}"
        rows = stored_rows(v)
        ballots = {k: row for k, row in rows.items() if k.startswith(b"L") and len(k) == 20}
        require(ballots == retained[i], f"{context} ballot identities")
        # A duplicate cannot turn four distinct votes into a quorum or change a revision.
        send(i, phase, sources[:1])
        v.status(0, 0, 1)
        quorum = len(sources) >= 5
        complete = phase == 2 and quorum
        ghost = 3 if phase == 2 or quorum else -1
        require(image.rx_live_view(v.obj, ghost, 3 if complete else -1, complete), f"{context} view")
        # An insufficient prevote set must explicitly deny a signing reservation.
        if phase == 1 and not quorum:
            v.begin(i, 2, refused=True)
        # Check proof availability separately from the native decision view.
        if phase == 2:
            require(image.rx_live_build(v.obj, c.byref(v.output)) == complete, f"{context} proof gate")
            # The fifth supporter can differ by side. Proof order is always canonical.
            if complete:
                prefix = b"RXGJ1" + digest(HEADERS[0]) + struct.pack("<QQ", 0, 1) + target(0) + target(3)
                items = [struct.pack("<H", j) + target(3) + released[2, j][-64:] for j in sorted(sources)]
                proofs[i] = v.output.read()
                require(proofs[i] == prefix + struct.pack("<H", len(items)) + b"".join(items),
                        f"{context} exact proof")
        require(stored_rows(v) == rows, f"{context} changed rows")

    # Every signer must release before any writer sees the other side's current phase.
    for phase in (1, 2):
        # Copy each borrowed envelope before another operation can reuse its buffers.
        for i, v in writers.items():
            v.begin(i, phase)
            v.record()
            v.release()
            released[phase, i] = v.output.read()
        # At exactly five prevotes every writer must already have released its precommit.
        if phase == 2 and len(pins) == 6:
            # Supply only the outstanding prevote from the opposite group.
            for i in pins:
                other = right if i in left else left
                send(i, 1, other[2:])
        # Finish local delivery everywhere before crossing the four- and five-voter barriers.
        for count in (None, 4, 5):
            # Check every recipient before any writer receives the next distinct vote.
            for i in pins:
                local, other = (left, right) if i in left else (right, left)
                order = local + other
                start = 0 if count is None else len(local) if count == 4 else 4
                end = len(local) if count is None else count
                send(i, phase, order[start:end])
                barrier(i, phase, order[:end])

    # The six-writer case also checks that a late supporter survives proof construction.
    if len(pins) == 6:
        # Both groups must incorporate their missing sixth precommit in the rebuilt proof.
        for i in pins:
            other = right if i in left else left
            send(i, 2, other[2:])
            barrier(i, 2, pins)

    snapshots = {}
    # Apply the locally built proof before capturing each writer's durable history.
    for i, v in writers.items():
        v.apply(2, proofs[i], voter=i)
        v.status(3, 1, 1)
        rows = snapshots[i] = stored_rows(v)
        commits = [row[197:-32] for k, row in rows.items() if k.startswith(b"RXGJ") and row[196] == 2]
        require(commits == [proofs[i]], f"{label} writer {i} durable proof")
        # Reservations bind the original signer even after positions one and two swap.
        signer = KEYS[32*i:32*i+32]
        signatures = {k: row[-96:-32] for k, row in rows.items() if k.startswith(b"G")}
        expected = {b"G" + signer + struct.pack("<QQB", 0, 1, p): released[p, i][-64:] for p in (1, 2)}
        require(signatures == expected, f"{label} writer {i} local signatures")
        v.close()
    # Shut down the entire cohort before reopening any independent database.
    for i, v in writers.items():
        require(stored_rows(v) == snapshots[i], f"{label} writer {i} shutdown")
        recovered = Voter(image, Path(v.path.decode()), False)
        recovered.status(3, 1, 1)
        recovered.close()
        require(stored_rows(recovered) == snapshots[i], f"{label} writer {i} recovery")


def base_round(image, directory):
    """Distinguish late support for a child from a completed split round."""
    # Deliver the deciding precommit on either side of ordinary progression.
    for last in ("split", "early", "late"):
        v = Voter(image, directory / f"base-{last}")
        v.begin(0)
        v.record()
        v.release()
        # Four votes for block three and one for its parent's sibling.
        for voter in range(5):
            v.send(signed(voter, target=2 if voter == 4 else 3))
        v.begin(0, 2, target=0, prior=3)
        v.record()
        v.release()
        v.send(signed(0, 2, 0))
        # The four descendant precommits leave a fifth one possible.
        for voter in range(1, 5):
            v.send(signed(voter, 2))
        v = v.reopen()
        v.begin(0, refused=True)
        v.begin(0, 2, refused=True)
        v.apply(1, expected=False, precommit=0)
        v.status(0, 0, 1)
        # Move the cursor on the base before the last descendant precommit.
        if last == "late":
            v.send(signed(5))
            v.apply(1, precommit=0)
            v = v.reopen()
            v.status(0, 0, 2)
            v.delayed(0)
            v.send(signed(5, 2))
            v = v.reopen()
            v.status(0, 0, 2)
            v.delayed(2)
            v = v.reopen()
            v.status(3, 1, 1)
            v.close()
            continue
        split = last == "split"
        v.send(signed(5, 2, 2 if split else 3))
        v.send(signed(5))
        # A completed split advances only the cursor, without a stale proof.
        if split:
            v.apply(1, precommit=0)
        # Five descendant signatures now authorize the actual handoff.
        else:
            v.apply(2, packet(first=1), precommit=0)
        v = v.reopen()
        v.status(*((0, 0, 2) if split else (3, 1, 1)))
        v.apply(1, expected=False)
        v.close()


def delayed(image, directory):
    """Recover round one outside both live rounds, including a change of keys."""
    # The first target keeps the active set. The second activates its successor.
    for base, head in ((0, 1), (1, 3)):
        v = Voter(image, directory / f"delayed-{head}")
        jump = packet(2, True, head=base)
        v.apply(5, jump)
        v.apply(3, jump)
        v = v.reopen()
        v.status(base, 0, 3)
        v.delayed(-1, number=0)
        v.delayed(-1, election=1)
        v.delayed(0, number=3)
        v.delayed(0, number=4)
        # Hold back exactly one precommit from the earlier round.
        for voter in range(5):
            v.send(signed(voter, 1, head))
            # The last voter only prevotes before the first check.
            if voter != 4:
                v.send(signed(voter, 2, head))
        v.delayed(0)
        v.send(signed(4, 2, head))
        v = v.reopen()
        v.delayed(-1, capacity=16)
        v.status(base, 0, 3)
        v.delayed(2 if base else 1)
        v = v.reopen()
        v.status(head, base, 1 if base else 3)
        v.delayed(-1 if base else 0)
        proofs = [packet(head=head)]
        reservations = []
        # The reordered electorate must reuse round numbers independently.
        if base:
            v.delayed(0, election=1)
            v.send(signed(1, 1, 3), False)
            v.begin(1, target=4, election=1)
            v.delayed(-2, election=1)
            v.send(signed(2, 1, 4, election=1))
            v.record()
            v.delayed(-2, election=1)
            v.release()
            reservations.append(b"G" + KEYS[64:96] + struct.pack("<QQB", 1, 1, 1))
            jump = packet(2, True, head=3, election=1)
            v.apply(5, jump)
            v.apply(3, jump)
            v = v.reopen()
            v.status(3, 1, 3)
            # Complete a different round-one proof under the new authority.
            for voter in range(5):
                v.send(signed(voter, 1, 4, election=1))
                v.send(signed(voter, 2, 4, election=1))
            v.delayed(-1)
            v.delayed(1, election=1)
            v = v.reopen()
            v.status(4, 1, 3)
            proofs.append(packet(head=4, election=1))
        v.close()
        with closing(sqlite3.connect(v.path)) as db:
            rows = dict(db.execute("select k,v from rx"))
        commits = [row[197:-32] for key, row in rows.items() if key.startswith(b"RXGJ") and row[196] == 2]
        require(sorted(commits) == sorted(proofs), "exact retained delayed proofs")
        require([key for key in rows if key.startswith(b"G")] == reservations, "delayed reservations")


def delayed_refusals(image, directory):
    """Keep earlier quorums off a sibling and halt an unsafe earlier view."""
    # A valid sibling proof and a descendant with two offenders both fail.
    for head in (2, 3):
        v = Voter(image, directory / f"refused-{head}")
        jump = packet(2, True, head=1)
        v.apply(5, jump)
        v.apply(3, jump)
        # Each phase alone has five valid signatures for the named target.
        for voter in range(5):
            v.send(signed(voter, 1, head))
            v.send(signed(voter, 2, head))
        # Count different equivocators across the two phases together.
        if head == 3:
            v.send(signed(0, 1, head, alternate=True))
            v.send(signed(1, 2, head, alternate=True))
        v.delayed(0)
        v = v.reopen()
        v.status(1, 0, 3)
        v.close()


def finalize(image, directory):
    """Drive signed commitments, a handoff, catch-up and retained halt."""
    # Even matching signed votes cannot substitute for our local steps.
    v = Voter(image, directory / "observer")
    v.apply(4, packet())
    v.apply(4, packet())
    # Recover both full quorums without any local signing reservation.
    for voter in range(5):
        v.send(signed(voter))
    v = v.reopen()
    v.apply(1, expected=False)
    v.apply(2, packet(), False)
    v.status(0, 0, 1)
    v.close()

    v = Voter(image, directory / "handoff")
    v.status(0, 0, 1)
    v.segment(0, [], 0)
    v.next_block(0)
    # Refuse the new set before activation and votes beyond the first change.
    v.send(signed(0, target=4, election=1), False)
    v.send(signed(0, target=4), False)
    v.apply(2, packet(), False)
    # Reorder, duplicate and retain everything needed for proof recovery.
    for voter in (4, 5, 3, 4, 2, 1):
        v.send(signed(voter, 2))
    v.apply(2, packet(), False)
    v.begin(0)
    v.record()
    v.release()
    # Build the prevote quorum after earlier precommits.
    for voter in (2, 4, 0, 1, 3):
        v.send(signed(voter))
    v.begin(0, 2)
    v.record()
    v.release()
    v.send(signed(0, 2))
    v.apply(2, packet()[:-1], False)
    v.apply(1)
    v = v.reopen()
    v.status(0, 0, 2)
    v.apply(2, packet())
    v = v.reopen()
    v.status(3, 1, 1)
    v.next_block(0, 1)
    v = v.reopen()
    v.next_block(1, 3)
    v.next_block(3)
    v.next_block(2, refused=True)
    v.next_block(4, refused=True)
    # Reject stale heads, an alternate posterior and short snapshot storage.
    for fault in (1, 2, 3):
        v.next_block(0, fault=fault, refused=True)
    v.segment(0, [1, 3], 2)
    v.segment(0, None, 1)
    v.segment(1, [3])
    v.segment(2, None)
    v.segment(3, [], 0)
    v.segment(4, None)
    # Reject a different posterior, header, digest or revision.
    for fault in range(1, 5):
        v.segment(1, None, fault=fault)
    v.apply(2, packet(), False)
    v.send(signed(1, number=2), False)
    # A previously used key may sign under the new authority only.
    v.begin(0, target=4, election=1)
    v.record()
    v.release()
    v.begin(1, target=4, election=1)
    v.record()
    v.release()
    v.close()

    # A timed-out voter can catch up from a later complete round and sign again.
    v = Voter(image, directory / "skip")
    v.begin(0)
    v.record(15, expected=False)
    v.release(False)
    # This candidate lies before the change, keeping the same set.
    v.apply(5, packet(7, True, head=1)[:-1], False)
    v.apply(5, packet(7, True, head=1))
    v.apply(5, packet(7, True, head=1))
    v = v.reopen()
    v.apply(3, packet(7, True, head=1))
    v = v.reopen()
    v.status(1, 0, 8)
    v.apply(3, packet(7, True, head=1), False)
    v.begin(0, number=8)
    v.record()
    v.release()
    v.close()

    # With one offender in the packet's round, an extra local conflict
    # changes the combined fault count after restart.
    for split in (False, True):
        v = Voter(image, directory / f"jump-{split}")
        # Retain a single local conflicting prevote before the packet.
        v.send(signed(int(split), 1, number=7, alternate=True))
        v.apply(5, packet(7, True, pair=True))
        v = v.reopen()
        v.apply(3, packet(7, True, pair=True), not split)
        v = v.reopen()
        # Only the one-offender case may activate the new electorate.
        if split:
            v.status(0, 0, 1)
        # Reopening must recover the handoff and its new cursor together.
        else:
            v.status(3, 1, 1)
        v.apply(3, packet(7, True, pair=True), False)
        v.close()


def historical(image, directory):
    """Late round-seven ballots must affect live and restarted round ten alike."""
    # Compare pre-reservation delivery with buffered delivery before release.
    for queued in (False, True):
        # A shared offender is within budget. Two distinct offenders halt.
        for split in (False, True):
            v = Voter(image, directory / f"historical-{queued}-{split}")
            # Move the first proof outside both live rounds.
            for number in (7, 9):
                wire = packet(number, True, head=1)
                v.apply(5, wire)
                v.apply(3, wire)
                v = v.reopen()
                v.status(1, 0, number + 1)
            # Buffer both late statements during an outstanding request.
            if queued:
                v.begin(3, number=10)
            v.send(signed(0, 1, 1, number=7, alternate=True))
            v.send(signed(int(split), 2, 1, number=7, alternate=True))
            # The cached signature must be suppressed after the drain.
            if queued:
                v.record()
                v.release(not split)
            # A fresh reservation must fail before contacting the signer.
            else:
                v.begin(3, number=10, refused=split)
                # A single offender still permits voting.
                if not split:
                    v.record()
                    v.release()
            # Retain later evidence even while halted.
            proof = packet(12, True) if queued else packet(8)
            v.apply(5 if queued else 4, proof)
            v.apply(3 if queued else 2, proof, not split)
            # A failed replay permits diagnostics without rollback or signing.
            if split:
                v.status(1, 0, 10)
                v.next_block(0, refused=True)
                v.segment(0, None)
                v.segment(1, None)
                v.begin(4, number=10, refused=True)
                v.close()
                require(not image.rx_live_open(v.obj, v.path, len(v.path)+1, FIELDS, False), "unsafe restart")
                v.status(1, 0, 10)
            # Both delayed commits and later catch-up can complete a safe handoff.
            else:
                v = v.reopen()
                v.status(3, 1, 1)
                v.segment(0, [1, 3])
                v.next_block(0, 1)
                v.next_block(1, 3)
            v.close()

    # Both local completions are present before a late historical conflict.
    for split in (False, True):
        v = Voter(image, directory / f"ordinary-{split}")
        # Advance twice so checking the immediate predecessor alone misses it.
        for number in (7, 9):
            wire = packet(number, True, head=1)
            v.apply(5, wire)
            v.apply(3, wire)
        # Complete both exact local reservations and both retained quorums.
        for phase in (1, 2):
            v.begin(0, phase, number=10)
            v.record()
            v.release()
            # Deliver the local statement alongside four peers.
            for voter in range(5):
                v.send(signed(voter, phase, number=10))
        v.send(signed(0, 1, 1, number=7, alternate=True))
        v.send(signed(int(split), 2, 1, number=7, alternate=True))
        v.apply(1, expected=not split)
        v.status(1, 0, 10 if split else 11)
        v.close()


def exercise(image, directory):
    """Separate pending, completed, unsafe and racing databases."""
    v = Voter(image, directory / "normal")
    v.begin(0)
    v.send(signed(1, target=4), False)
    v.send(signed(1, phase=0), False)
    v.send(signed(1)[:-1], False)
    v.send(signed(1))
    v.record()
    v.release()
    v.release(False)
    v = v.reopen()
    v.begin(0, refused=True)
    v.send(signed(0))
    # A quorum is necessary before precommit.
    v.begin(0, 2, refused=True)
    # Exercise delayed and repeated delivery before selecting the GHOST.
    for voter in (4, 3, 2, 4):
        v.send(signed(voter))
    v.begin(0, 2)
    v.record()
    v.release()
    v.close()

    # The local prevote can be deeper than the precommit GHOST.
    for move in (False, True):
        v = Voter(image, directory / f"ancestor-{move}")
        v.begin(0)
        v.record()
        v.release()
        v.send(signed(0))
        # Four descendants leave the common ancestor as the only quorum.
        for voter in range(1, 5):
            v.send(signed(voter, target=3 if move and voter < 4 else 1))
        v.begin(0, 2, target=1, prior=3)
        # One more descendant moves the GHOST during signing.
        if move:
            v.send(signed(5))
        v.record()
        v.release(not move)
        # Keep the electorate unchanged and commit before advancing the cursor.
        if not move:
            # Both local phases must still be checked in the older link.
            for voter in range(5):
                v.send(signed(voter, 2, 1))
            v.apply(2, packet(head=1), precommit=1)
            v.apply(1, precommit=1)
            v.status(1, 0, 2)
            # Exercise later reads, finish, changed buffers and mandatory shortages.
            for fault in range(14):
                accept = fault in (0, 3, 7, 10, 11, 12, 13)
                require(image.rx_live_pair(v.obj, fault, accept), f"adjacent replay {fault}")
        v.close()

    v = Voter(image, directory / "suppressed")
    v.begin(0)
    v.record()
    # Simulate a crash after response verification but before release.
    v = v.reopen()
    # Five peer votes cannot stand in for our own released prevote.
    for voter in range(1, 6):
        v.send(signed(voter))
    v.begin(0, 2, refused=True)
    v.begin(1, refused=True)
    v.close()

    v = Voter(image, directory / "unsafe")
    v.begin(0)
    # Different double voters in each phase must suppress publication.
    for phase in (1, 2):
        v.send(signed(phase, phase))
        v.send(signed(phase, phase, alternate=True))
    v.record()
    v.release(False)
    v = v.reopen()
    v.begin(4, refused=True)
    v.close()

    v = Voter(image, directory / "timeout")
    v.begin(0)
    v.send(signed(2))
    v.record(15, expected=False)
    v.record(16, expected=False)
    v.release(False)
    v = v.reopen()
    v.begin(0, refused=True)
    v.begin(1)
    v.record(valid=False, expected=False)
    v = v.reopen()
    v.begin(1, refused=True)
    v.begin(3)
    v = v.reopen()
    v.begin(3, refused=True)
    v.close()

    v = Voter(image, directory / "race")
    v.begin(0)
    other = Voter(image, v.path, False)
    other.send(signed(1))
    other.close()
    v.record(expected=False)
    v = v.reopen()
    v.begin(0, refused=True)
    v.close()


def missing_voter(image, directory):
    """Compare cold and warm replay with a silent disabled sixth position."""
    try:
        # The last key duplicates an earlier signer or is the Safrole null key.
        for label, last in (("duplicate", KEYS[:32]), ("null", b"\x02" + bytes(31))):
            configure(fixture_key, KEYS[:160] + last)
            v = Voter(image, directory / f"silent-{label}")
            # Both local statements have five distinct authenticated positions.
            for phase in (1, 2):
                v.begin(0, phase)
                v.record()
                v.release()
                # Retransmission cannot increase the enabled count.
                for signer in (0, 1, 2, 3, 4, 4):
                    v.send(signed(signer, phase))
            v.apply(1)
            v = v.reopen()
            v.status(0, 0, 2)
            require(image.rx_live_missing(v.obj), f"silent {label} standalone")
            require(image.rx_live_pair(v.obj, 0, True), f"silent {label} replay")
            v.close()
    finally:
        configure(fixture_key)


def private_replay():
    """Reject consumers of the private comparison through both module paths."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        source = Path(directory) / "consumer.xlls"
        # Cover both comparison and consumption, including the immediate tally.
        for symbol in ("@replay.walk", "@replay.decode", "@replay.same", "@replay.round.stored",
                       "@tally.phase", "@tally.disjoint", "@round.finish"):
            # Inclusion grants wider access than a selective public import.
            for directive in ("&include <rx-finality:replay>",
                              f"&import <rx-finality:replay> {{ {symbol} }}"):
                source.write_text(
                    "; Copyright (c) 2026, 2027 ragnarox contributors\n"
                    "; SPDX-License-Identifier: MIT OR Apache-2.0\n"
                    f"{directive}\n"
                    "; Attempt to expose a private verifier to another caller.\n"
                    f"define ptr @probe() {{ &ret {symbol} }}\n"
                )
                result = subprocess.run([ROOT / "tools/native-xllc", "check", source], cwd=ROOT,
                                        capture_output=True, text=True)
                require(result.returncode and "private_access" in result.stderr
                        and symbol in result.stderr, f"{directive} {symbol}")



def main():
    """Run the same externally signed cases at both levels."""
    private_replay()
    names = ("beefy", "finality", "storage", "chain", "types", "codecs", "audit", "stf",
             "work", "assurance", "guarantee", "erasure", "merkle", "pvm", "lib/crypto")
    imports = [arg for path in names for arg in ("-I", f"rx-{Path(path).name}={path}")]
    imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
    # Use only the pinned SQLite object and fresh databases under build.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = build_library(out, HERE / "live.xlls", imports, level=level,
                                  libraries=(ROOT / "build/storage/sqlite3.o",))
            bind(image)
            exercise(image, out)
            base_round(image, out)
            delayed(image, out)
            delayed_refusals(image, out)
            finalize(image, out)
            network(image, out)
            split_delivery(image, out, (3, 4))
            split_delivery(image, out, (3, 4, 5))
            historical(image, out)
            missing_voter(image, out)
            print(level, "coordinator passed", flush=True)


# Imports only define the public fixture.
if __name__ == "__main__":
    main()
