#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Proposed admission policy over a real resident owner. No signer or dispatch."""

import ctypes as c
from pathlib import Path
import tempfile

from resident import ROOT, Owner, ZERO, bind, build_library, encode, require, tip, unchanged, reservation_pairs

CLOCK = [(b"T", b"t" * 40, True)]


def cost(*batches):
    """Charge each nonempty transaction and every physical mutation."""
    payload = sum(len(encode(rows)) for rows in batches)
    return payload + 213 * len(batches), sum(map(len, batches)), payload


def total(a, b):
    """Keep replay, physical rows and staging independent."""
    return tuple(x + y for x, y in zip(a, b))


def expected(batches):
    """Compute independent physical evidence without consulting the candidate."""
    head, log = ZERO, b""
    # Preserve order including shadowed rows.
    for i, batch in enumerate(batches, 1):
        payload = encode(batch)
        head = tip(i, len(log) + 213 + len(payload), head[-32:], payload)
        log += head + payload
    return head, log


def matches(intent, rows):
    """Check returned opaque bytes against the panel only at completion time."""
    proposal, sealed, vote, signed = reservation_pairs()
    # The variable-size proposal also has a known short fixture reply.
    if intent == tuple(proposal):
        return rows == sealed or rows == [(proposal[0][0], b"s" * 512, True)]
    return intent == tuple(vote) and rows == signed


class Policy:
    """One outstanding intent, serialized calls and a fixed completion ceiling."""

    def __init__(self, owner, intent, probe=False):
        """Keep only known pending bytes and protocol width limits."""
        self.owner, self.intent, self.probe = owner, tuple(intent), probe
        self.keys = tuple(k for k, _, _ in intent)
        self.bound = (131339, 1, 131126) if self.keys[0].startswith(b"P") else (667, 2, 454)
        self.lease = owner.leases[-1]
        # Only a verified empty generation may start without cold classification.
        self.state = "empty" if owner.lib.state(owner.p, ZERO, 0, 0, False) else "unverified"

    def fits(self, need):
        """Query the native counters on every admission, including after cold replay."""
        free = (c.c_uint64 * 3)()
        # A stale empty view cannot spend against an intervening publication.
        if self.state == "empty" and not self.owner.lib.state(self.owner.p, ZERO, 0, 0, False):
            return False
        return (self.lease is self.owner.leases[-1] and self.owner.lib.free(self.owner.p, free)
                and all(n <= x for n, x in zip(need, free)))

    def submit(self, rows, after):
        """An ambiguous finish ends all permission to submit on this owner."""
        self.state = "fenced"
        staged, committed = self.owner.attempt(rows)
        require(staged == len(rows), "unexpected partial staging")
        # Never turn an uncertain outcome into a successful response.
        if not committed:
            return False
        self.state = after
        return True

    def reserve(self):
        """Prepay the worst completion before the first durable write."""
        need = total(cost(self.intent), self.bound)
        return (not self.probe and self.state == "empty" and self.fits(need)
                and self.submit(self.intent, "acquired"))

    def recover(self, batches):
        """Reconstruct only pending or complete from the independently pinned prefix."""
        require(self.state == "unverified" and self.lease is self.owner.leases[-1], "recovery state")
        self.state = "fenced"
        inspect(self.owner, batches)
        relevant = [tx for tx in batches if any(k in self.keys for k, _, _ in tx)]
        # Never treat a missing or conflicting pending intent as newly acquired.
        if not relevant or tuple(relevant[0]) != self.intent:
            return False
        # A pending pair retains the whole completion charge across reopen.
        if len(relevant) == 1 and self.fits(self.bound):
            self.state = "pending"
        # Require the paired completion, including the watermark if present.
        elif len(relevant) == 2 and matches(self.intent, relevant[1]):
            self.state = "complete"
        return self.state != "fenced"

    def compete(self, rows):
        """Disallow aliasing either key, including W under a distinct G."""
        # RXJ1 state inspection and uncertain owners expose no writer.
        if self.probe or self.state in ("unverified", "fenced") or any(k in self.keys for k, _, _ in rows):
            return False
        need = cost(rows)
        # Reopened pending work remains charged even without a completion right.
        if self.state in ("pending", "acquired"):
            need = total(need, self.bound)
        return self.fits(need) and self.submit(rows, self.state)

    def complete(self, intent, rows):
        """Compare a later opaque reply to independent fixture bytes before staging."""
        charge = cost(rows)
        return (not self.probe and self.state == "acquired" and tuple(intent) == self.intent
                and tuple(k for k, _, _ in rows) == self.keys
                and all(replace for _, _, replace in rows)
                and all(x <= y for x, y in zip(charge, self.bound))
                and (len(rows) == 1 or charge == self.bound)
                and self.fits(charge) and matches(self.intent, rows)
                and self.submit(rows, "complete"))


def inspect(owner, batches):
    """Compare every byte, then verify all latest values after cold admission."""
    head, log = expected(batches)
    db = owner.root / "db"
    require((db / "tip").read_bytes() == head and (db / "log").read_bytes() == log, "physical chain")
    owner.verify({k: v for tx in batches for k, v, _ in tx})


def limits(lib, root, intent, reply):
    """Refuse one-short pairs before reserve and protect both rows of a vote."""
    pair = cost(intent, reply)
    require(pair == ((131783, 2, 131357) if len(intent) == 1 else (1270, 4, 844)), "pair widths")
    # Give a competing T enough room in every dimension except the selected one.
    for short in (0, 1, 2, None):
        exact = total(pair, cost(CLOCK))
        room = tuple(n - int(i == short) for i, n in enumerate(exact))
        with tempfile.TemporaryDirectory(dir=root) as folder:
            owner = Owner(lib, Path(folder))
            # Refuse the pair itself at each one-short boundary.
            if short is not None:
                low = tuple(n - int(i == short) for i, n in enumerate(pair))
                owner.open(create=True, limits=low)
                with unchanged(owner.root):
                    require(not Policy(owner, intent).reserve(), "one short")
                    require(lib.state(owner.p, ZERO, 0, 0, False), "no publication")
                owner.close()
            owner.open(create=short is None, limits=room)
            gate = Policy(owner, intent)
            require(gate.reserve(), "acquire")
            with unchanged(owner.root):
                require(not gate.reserve(), "duplicate")
                require(not gate.complete(CLOCK, reply), "wrong intent")
                require(not gate.complete(intent, CLOCK), "wrong key")
                key, value, _ = reply[0]
                wrong = [(key, bytes([value[0] ^ 1]) + value[1:], True), *reply[1:]]
                require(not gate.complete(intent, wrong), "wrong reply")
                oversized = [(key, value + b"x", True), *reply[1:]]
                require(not gate.complete(intent, oversized), "over ceiling")
                # A partial G/W pair is never a completion.
                if len(reply) == 2:
                    require(not gate.complete(intent, reply[:1]), "missing watermark")
                    short_vote = [(key, value[:-1], True), reply[1]]
                    require(not gate.complete(intent, short_vote), "fixed vote length")
                    other = [(b"G" + bytes([1]) * 49, intent[0][1], False), intent[1]]
                    require(not gate.compete(other), "shared watermark")
            allowed = short is None
            require(gate.compete(CLOCK) == allowed, "competing time change")
            require(not gate.compete(CLOCK), "credit spent twice")
            require(gate.complete(intent, reply), "exact completion")
            require(not gate.complete(intent, reply), "duplicate completion")
            owner.close()
            batches = [intent, CLOCK, reply] if allowed else [intent, reply]
            owner.open(expected(batches)[0], limits=room)
            inspect(owner, batches)
            owner.close()


def faults(lib, root, intent, reply):
    """Distinguish pre-publication refusal from durable success with lost response."""
    pair = cost(intent, reply)
    # Interrupt either transaction on each side of the real publisher.
    for completing, lost in ((False, False), (False, True), (True, False), (True, True)):
        with tempfile.TemporaryDirectory(dir=root) as folder:
            owner = Owner(lib, Path(folder))
            owner.open(create=True, limits=pair)
            gate = Policy(owner, intent)
            batches = []
            # The completion cut starts from an acknowledged pending row.
            if completing:
                require(gate.reserve(), "setup reserve")
                batches.append(intent)
            prior = expected(batches)[0]
            require(lib.fault(owner.p, lost), "arm cut")
            ok = gate.complete(intent, reply) if completing else gate.reserve()
            require(not ok and gate.state == "fenced", "ambiguous result")
            require(not lib.begin(owner.p, False) and not lib.begin(owner.p, True), "native fence")
            require(not gate.compete(CLOCK), "policy fence")
            owner.close()
            # Independent fault placement determines which prefix can be pinned.
            if lost:
                batches.append(reply if completing else intent)
                owner.open(prior, limits=pair, reject=True)
            # A pre-publication failure cannot satisfy the predicted successor.
            else:
                future = expected([*batches, reply if completing else intent])[0]
                owner.open(future, limits=pair, reject=True)
            head = expected(batches)[0]
            with unchanged(owner.root):
                owner.open(head, limits=pair)
                inspect(owner, batches)
                cold = Policy(owner, intent)
                # Reconstruct the obligation without acquiring a new right.
                if batches:
                    status = "pending" if len(batches) == 1 else "complete"
                    require(cold.recover(batches) and cold.state == status, "cold credit")
                    require(not cold.reserve() and not cold.complete(intent, reply), "cold rights")
                    require(not cold.compete(CLOCK), "spent protected rows")
                owner.close()


def slack(lib, root, intent, reply):
    """Separate conflicts from exhaustion and allow only budgeted recovery writes."""
    room = total(cost(intent, reply, CLOCK), cost(intent))
    with tempfile.TemporaryDirectory(dir=root) as folder:
        owner = Owner(lib, Path(folder))
        owner.open(create=True, limits=room)
        gate = Policy(owner, intent)
        earlier = Policy(owner, intent)
        require(gate.reserve(), "slack")
        with unchanged(owner.root):
            require(not earlier.compete(CLOCK), "invalidated empty view")
            # Leave enough space for this competing pair to expose key conflicts.
            if len(intent) == 2:
                other = [(b"G" + bytes([1]) * 49, intent[0][1], False), intent[1]]
                require(not gate.compete(other), "distinct G shares W")
            require(not gate.compete(reply[-1:]), "conflicting replacement")
        owner.close()
        head = expected([intent])[0]
        with unchanged(owner.root):
            # Neither a stale warm policy nor an unclassified cold owner can spend credit.
            owner.open(head, limits=cost(intent, reply))
            require(not gate.complete(intent, reply), "retired lease")
            cold = Policy(owner, intent)
            require(not cold.compete(CLOCK) and not cold.reserve(), "unverified spend")
            require(not cold.complete(intent, reply), "unverified completion")
            require(cold.recover([intent]) and not cold.compete(CLOCK), "protected pending")
            owner.close()
            # Each missing unit refuses writable recovery without losing the pending pair.
            for short in range(3):
                exact = (*cost(intent, reply)[:2], cost(reply)[2])
                low = tuple(n - int(i == short) for i, n in enumerate(exact))
                owner.open(head, limits=low)
                failed = Policy(owner, intent)
                require(not failed.recover([intent]) and not failed.compete(CLOCK), "cold short")
                owner.close()
            owner.open(head, limits=room)
            probe = Policy(owner, intent, probe=True)
            require(probe.recover([intent]) and not probe.compete(CLOCK), "RXJ1 probe")
            require(not probe.reserve() and not probe.complete(intent, reply), "probe rights")
            owner.close()
        owner.open(head, limits=room)
        cold = Policy(owner, intent)
        with unchanged(owner.root):
            require(not cold.compete(CLOCK) and not cold.reserve(), "unverified slack")
        require(cold.recover([intent]) and cold.compete(CLOCK), "permitted recovery clock")
        require(not cold.complete(intent, reply), "no restored acquisition")
        owner.close()
        owner.open(expected([intent, CLOCK])[0], limits=room)
        inspect(owner, [intent, CLOCK])
        owner.close()


def run(lib, root):
    """Reuse the resident panel's opaque P and G/W shapes without signing."""
    proposal, sealed, vote, signed = reservation_pairs()
    # Exercise fixed pairs and variable proposals against their own independent caps.
    for intent, reply in ((proposal, sealed), (vote, signed)):
        limits(lib, root, intent, reply)
        faults(lib, root, intent, reply)
        slack(lib, root, intent, reply)
    with tempfile.TemporaryDirectory(dir=root) as folder:
        owner = Owner(lib, Path(folder))
        owner.open(create=True, limits=cost(proposal, sealed))
        gate = Policy(owner, proposal)
        require(gate.reserve(), "maximum prepaid")
        # Only now supply the shorter opaque response.
        small = [(proposal[0][0], b"s" * 512, True)]
        require(gate.complete(proposal, small), "below bound")
        owner.close()
        inspectable = [proposal, small]
        owner.open(expected(inspectable)[0], limits=cost(*inspectable))
        inspect(owner, inspectable)
        owner.close()


# Reuse the optimized resident bridge and disposable local storage only.
if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        path = Path(directory)
        source = Path(__file__).with_name("resident.xlls")
        run(bind(build_library(path, source, [], level="-O3")), path)
    print("verified experimental completion capacity, contention and cold outcomes")
