# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline checks for the fixed six-validator public Tiny fixture."""

import ctypes as c
from functools import lru_cache
from hashlib import blake2b
from pathlib import Path
import struct
import tempfile

from checkpoint import BUILD
from payload import verify


def require(condition, reason):
    """Keep checks enabled even under optimized Python."""
    # Any failed invariant invalidates the entire audit.
    if not condition:
        raise ValueError(reason)


def digest(value):
    """Compute a local archive seal or public message digest."""
    return blake2b(value, digest_size=32).digest()


def sealed(raw):
    """Check all bytes before consuming a checksummed row."""
    require(len(raw) >= 32 and digest(raw[:-32]) == raw[-32:], "archive checksum")
    return raw[:-32]


@lru_cache(maxsize=2)
def verifier(level):
    """Reuse the compiled public verifier across stopped directories."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = verify.build_library(Path(tmp), Path(__file__).with_suffix(".xlls"), [], level="-O" + level)
        lib.rx_restart_vote.argtypes = [c.c_void_p, c.c_void_p, c.c_uint64, c.c_void_p]
        lib.rx_restart_vote.restype = c.c_bool
        return lib


def verify_all(messages, level):
    """Verify completed responses using the existing linked Ed25519 verifier."""
    # Every signature must authorize the exact reconstructed public message.
    for signer, message, signature in messages:
        require(verifier(level).rx_restart_vote(signer, message, len(message), signature), "vote signature")


def progress(rows, headers, genesis, revision, final):
    """Walk the sealed finality journal backwards from the active selector."""
    found, active = {}, None
    require((b"F" in rows) == (b"RXGF" in rows), "detached selector or journal")
    # A missing selector is valid only before voting starts.
    if b"F" in rows:
        selector = sealed(rows[b"F"])
        require(len(selector) == 85 and selector[:37] == b"RXGF1" + genesis, "selector")
        active = selector[5:]
        require(int.from_bytes(active[40:48], "little") > 0, "inactive round")
    # Journal references bind revision, digest and exact finalized target.
    if b"RXGF" in rows:
        tip = sealed(rows[b"RXGF"])
        require(len(tip) == 44 and tip[:4] == b"RXGF", "journal head")
        cursor, expected = int.from_bytes(tip[4:12], "little"), tip[12:]
        require(0 < cursor <= revision, "journal revision")
        # A strictly decreasing revision excludes cycles and replay loops.
        while cursor:
            key = b"RXGJ" + struct.pack("<Q", cursor)
            raw = rows[key]
            item = sealed(raw)
            require(len(item) >= 197 and raw[-32:] == expected and item[:12] == key, "journal reference")
            prior = int.from_bytes(item[12:20], "little")
            require(prior < cursor and item[52:84] == genesis, "journal order")
            target, kind = item[132:164], item[196]
            require(target in headers and headers[target][-32:] == item[164:196], "journal root")
            require(kind <= 3 and (kind == 0) == (prior == 0) and (kind >= 2) == (len(item) > 197),
                    "journal evidence")
            # The newest decision must agree with the catalog and selector.
            if not found:
                require(active == item[52:132] and target.hex() == final, "journal selector")
            found[key.hex()] = expected.hex()
            cursor, expected = prior, item[20:52]
        require(expected == bytes(32) and target == genesis, "journal anchor")
    require(len(found) == sum(k.startswith(b"RXGJ") and len(k) == 12 for k in rows), "detached decision")
    return found, active


class Electorates:
    """Resolve voting positions from the actual parent of each verified C(8)."""

    def __init__(self, genesis, roster, snapshots):
        """Keep the original single-set check unless the caller supplied posteriors."""
        self.genesis = genesis
        self.keys = [roster[33+336*i:65+336*i] for i in range(6)]
        self.orders = {0: list(range(6))}
        self.roots = [genesis]
        self.bases = {}
        self.authorities = {}
        self.parents = {}
        # The original fixture has a fixed order and no handoff journal.
        if snapshots is None:
            return
        require(len(set(self.keys)) == 6, "duplicate pinned identity")
        # Process all branches in acceptance order. Only finality can activate a set.
        for target, (parent, chapter) in snapshots.items():
            require(len(chapter) == 2017 and chapter[0] == 6, "Tiny posterior roster")
            keys = [chapter[33+336*i:65+336*i] for i in range(6)]
            require(set(keys) == set(self.keys), "changed Tiny membership")
            self.parents[target] = parent
            order = [self.keys.index(key) for key in keys]
            base = target
            # Repeated assignments inherit their change anchor even across epochs.
            if parent is not None and order == self.bases[parent][1]:
                base = self.bases[parent][0]
            self.bases[target] = base, order

    def keys_for(self, number):
        """Only a finalized handoff can authorize a different ballot assignment."""
        require(number in self.orders, "unknown voting set")
        return [self.keys[i] for i in self.orders[number]]

    def allowed(self, number, target):
        """The outgoing electorate may vote on the change itself, never its child."""
        require(number in self.orders, "unknown voting set")
        # The fixed verifier accepts only set zero.
        if self.bases:
            base = self.roots[number]
            require(target in self.parents, "unknown vote target")
            parent = self.parents[target]
            require(target == base or (parent is not None and self.bases[parent][0] == base),
                    "vote crosses electorate boundary")

    def replay(self, rows, decisions, headers):
        """Validate historical selectors against ordered keys and the change anchor."""
        previous = self.genesis
        number = cursor = 0
        # The sealed selector chain was read newest first by progress().
        for address in reversed(decisions):
            item = rows[bytes.fromhex(address)][:-32]
            target = item[132:164]
            self.allowed(number, target)
            current = target
            # A sibling cannot replace an already finalized target.
            while current != previous:
                current = self.parents[current]
                require(current is not None, "non-descendant finality")
            base, order = self.bases[target]
            election, rnd = struct.unpack_from("<QQ", item, 84)
            # Proofs are always addressed to the previous selector, including handoff.
            if item[196] >= 2:
                proof = item[197:]
                require(len(proof) >= 181 and proof[37:45] == struct.pack("<Q", number), "proof set")
                require(proof[53:85] in self.parents, "unknown proof base")
                self.allowed(number, proof[53:85])
                signed_round = int.from_bytes(proof[45:53], "little")
                # Catch-up skips strictly ahead. A commit can arrive late.
                if item[196] == 3:
                    require(cursor < signed_round < 2**64 - 1, "catch-up round")
                    cursor = signed_round + 1
                # A normal proof cannot import a future round or repeat finality.
                else:
                    require(0 < signed_round <= cursor and target != previous, "commit round")
            # Start and next-round rows cannot change the finalized target.
            else:
                require(target == previous, "unproved change")
                cursor += 1
            # A new order starts at round one once its change block is finalized.
            if base != self.roots[number]:
                require(base == target and rnd == 1, "invalid handoff")
                cursor = 1
                number += 1
                self.roots.append(base)
                self.orders[number] = order
            require(election == number and rnd == cursor, "journal set or round")
            keys = b"".join(self.keys_for(number))
            authority = digest(b"RXGA1" + self.genesis + struct.pack("<Q", number) + base
                               + headers[base][-32:] + struct.pack("<H", 6) + keys)
            require(item[100:132] == authority, "journal authority")
            self.authorities[number] = authority
            previous = target


def audit(rows, headers, wires, genesis, position, roster, revision, final, level, require_votes, sets):
    """Match the local vote reservations, selector, watermarks and responses."""
    signer = sets.keys[position]
    decisions, active = progress(rows, headers, genesis, revision, final)
    votes, messages, phases = {}, [], {}
    cursor = list(struct.unpack_from("<QQ", active, 32)) if active else []
    # Rotating fixtures must bind every set to a finalized posterior.
    if sets.bases:
        sets.replay(rows, decisions, headers)
    require(not cursor or cursor[0] in sets.orders, "unsupported voting set")
    # Local signing requires an actual selector. A catch-up can skip entire rounds.
    selectors = [(int.from_bytes(k[4:], "little"), struct.unpack_from("<QQ", rows[k], 84))
                 for k in map(bytes.fromhex, decisions)]
    selected = {pair for _, pair in selectors}
    # The fixture has one fixed local Ed25519 identity throughout a run.
    for key, raw in rows.items():
        # Restrict interpretation to the vote reservation namespace.
        if len(key) != 50 or key[:1] != b"G":
            continue
        data = sealed(raw)
        require(key[1:33] == signer and len(data) in (150, 214), "vote identity")
        require(data[:54] == b"RXR1" + key and data[54:86] == genesis, "vote binding")
        number, rnd, phase = struct.unpack_from("<QQB", key, 33)
        require(phase <= 2 and rnd > 0 and (number, rnd) in selected and [number, rnd] <= cursor, "vote cursor")
        # A retained reservation keeps its historical set even after handoff.
        if sets.bases:
            require(data[86:118] == sets.authorities[number], "historical authority")
        # Within the current set every reservation uses the same electorate.
        if number == cursor[0]:
            require(data[86:118] == active[48:], "vote authority")
        voter = sets.orders[number].index(position)
        prefix = b"RXGV1" + genesis + key[33:] + struct.pack("<H", voter)
        targets = [prefix + value for value in headers.values() if digest(prefix + value) == data[118:150]]
        require(len(targets) == 1, "vote target")
        sets.allowed(number, digest(targets[0][56:-32]))
        signature = data[150:]
        # Pending records carry a binding but no signed response.
        if signature:
            messages.append((signer, targets[0], signature))
        votes[key.hex()] = [digest(data[:150]).hex(), signature.hex()]
        phases[number, rnd, phase] = bool(signature)
    require(not require_votes or (messages and decisions), "missing completed votes or journal")
    marks = [k for k in rows if len(k) == 33 and k[:1] == b"W"]
    require(marks == ([b"W" + signer] if phases else []), "vote watermark coverage")
    watermark = []
    # Never accept a precommit before a completed prevote in that round.
    for number, rnd, phase in phases:
        require(phase != 2 or phases.get((number, rnd, 1)), "premature precommit")
    # The latest acquisition and its completion bit must agree exactly.
    if marks:
        mark = sealed(rows[marks[0]])
        require(len(mark) == 59 and mark[:33] == marks[0], "watermark key")
        latest = struct.unpack_from("<QQB", mark, 33)
        rev, done = struct.unpack_from("<QB", mark, 50)
        require(latest == max(phases) and done == int(phases[latest]) and 0 < rev <= revision, "watermark")
        # Decisions are newest first. A later repeat cannot move the opening revision.
        at_write = next((pair for start, pair in selectors if start <= rev), None)
        require(at_write == latest[:2], "watermark selector")
        watermark = [*latest, rev, done]
    sent = proposals(rows, headers, wires, roster[1+336*position:33+336*position], revision)
    ballots = evidence(rows, headers, genesis, sets, messages)
    verify_all(messages, level)
    signed = {}
    # Reject conflicting targets or signatures at a single signing address.
    for public, message, signature in messages:
        address = (public + message[37:54]).hex()
        value = digest(message + signature).hex()
        require(signed.setdefault(address, value) == value, "conflicting signatures")
    return dict(signed=signed, checked=len(messages), proposals=sent, ballots=ballots, votes=votes, decisions=decisions, cursor=cursor, watermark=watermark,
                authority=active[48:].hex() if active else "")


def preserve(old, new):
    """Allow a pending intent to complete once, never change binding or response."""
    require(old["cursor"] <= new["cursor"], "voting round regressed")
    # A set number cannot be rebound to another electorate across a restart.
    if old["cursor"] and old["cursor"][0] == new["cursor"][0]:
        require(old["authority"] == new["authority"], "authority changed")
    # Preserve recorded ballots and all signatures seen before the outage.
    for field in ("ballots", "signed"):
        require(old[field].items() <= new[field].items(), "lost " + field)
    # A proposal may only advance from a pending to a completed result.
    for key, (binding, response) in old["proposals"].items():
        current = new["proposals"].get(key)
        require(current and current[0] == binding, "changed proposal")
        require(not response or current[1] == response, "changed proposal response")
    # Journal decisions are immutable even after the active tip advances.
    for key, value in old["decisions"].items():
        require(new["decisions"].get(key) == value, "lost finality decision")
    # A completed signature cannot disappear or be replaced.
    for key, (binding, response) in old["votes"].items():
        current = new["votes"].get(key)
        require(current and current[0] == binding, "changed vote intent")
        require(not response or current[1] == response, "changed vote response")
    # High-water marks also order delayed callbacks by decision revision.
    if old["watermark"]:
        require(new["watermark"] and new["watermark"][3] >= old["watermark"][3], "old watermark")


def evidence(rows, headers, genesis, sets, messages):
    """Check all peer ballot addresses and compact proofs in their signing order."""
    ballots, expected = {}, set()
    # Every manifest declares exact counts per phase and voter.
    for key, raw in rows.items():
        # Ignore unrelated namespaces and individual ballot values.
        if len(key) != 17 or not key.startswith(b"L"):
            continue
        manifest = sealed(raw)
        keys = sets.keys_for(int.from_bytes(key[1:9], "little"))
        profile = digest(genesis + b"".join(keys))
        require(len(manifest) == 61 and manifest[:49] == key + profile, "ballot profile")
        require(key[9:] != bytes(8), "ballot cursor")
        # This non-equivocating fixture permits one vote per address.
        for slot, count in enumerate(manifest[49:]):
            require(count <= 1, "conflicting ballot")
            # An empty slot has no wire record.
            if count:
                expected.add(key + struct.pack("<HB", slot, 0))
    require(expected == {k for k in rows if len(k) == 20 and k.startswith(b"L")}, "ballot coverage")
    # Bind every received vote to its indexed target and voter.
    for key in expected:
        wire = rows[key]
        slot = int.from_bytes(key[17:19], "little")
        voter, phase = slot % 6, 1 + slot // 6
        prefix = b"RXGV1" + genesis + key[1:17] + struct.pack("<BH", phase, voter)
        require(wire.startswith(prefix) and wire[56:-64] in headers.values(), "ballot target")
        number = int.from_bytes(key[1:9], "little")
        sets.allowed(number, digest(wire[56:-96]))
        messages.append((sets.keys_for(number)[voter], wire[:-64], wire[-64:]))
        ballots[key.hex()] = digest(wire).hex()
    # Check every signed precommit and catch-up prevote in retained decisions.
    for key, raw in rows.items():
        # Journal framing and link checks precede this pass.
        if len(key) != 12 or not key.startswith(b"RXGJ"):
            continue
        item = sealed(raw)
        wire = item[197:]
        # Startup and ordinary round movement have no compact proof.
        if not wire:
            continue
        catchup = item[196] == 3
        domain = b"RXGC1" if catchup else b"RXGJ1"
        require(wire[:37] == domain + genesis and len(wire) >= 183, "proof prefix")
        number = int.from_bytes(wire[37:45], "little")
        keys = sets.keys_for(number)
        require(wire[53:85] in headers and headers[wire[53:85]][-32:] == wire[85:117], "proof base")
        require(wire[117:181] == item[132:196], "proof target")
        at = 181
        # The standalone commit omits the prevote list.
        for phase in ((1, 2) if catchup else (2,)):
            require(at + 2 <= len(wire), "short proof list")
            count = int.from_bytes(wire[at:at+2], "little")
            at += 2
            require(5 <= count <= 6, "fixture quorum")
            voters = set()
            # Resolve each compressed vote from the independently checked history.
            for _ in range(count):
                row = wire[at:at+130]
                at += 130
                voter = int.from_bytes(row[:2], "little")
                require(len(row) == 130 and voter < 6 and voter not in voters, "proof voter")
                voters.add(voter)
                sets.allowed(number, row[2:34])
                target = headers[row[2:34]]
                require(row[34:66] == target[-32:], "proof posterior")
                msg = b"RXGV1" + genesis + wire[37:53] + bytes([phase]) + row[:2] + target
                messages.append((keys[voter], msg, row[66:]))
        require(at == len(wire), "trailing proof data")
    return ballots


def proposals(rows, headers, wires, signer, revision):
    """Bind the saved unsigned-header digest and any completed block to the slot."""
    out = {}
    # Proposal identity is the local Bandersnatch key and little-endian slot.
    for key, raw in rows.items():
        # Only P plus signer and slot records enter this audit.
        if len(key) != 37 or key[:1] != b"P":
            continue
        item = sealed(raw)
        require(len(item) >= 145 and item[:41] == b"RXR1" + key and key[1:33] == signer, "proposal binding")
        require(0 < int.from_bytes(item[41:49], "little") <= revision, "proposal revision")
        require(headers[item[49:81]][-32:] == item[81:113], "proposal parent")
        wire = item[145:]
        # An acquired proposal may still be awaiting its response.
        if wire:
            require(len(wire) > 297 and wire[:64] == item[49:113] and wire[96:100] == key[-4:], "proposal slot")
            require(wires.get(digest(wire)) == item[113:145], "unmatched completed proposal")
        out[key.hex()] = [digest(item[:145]).hex(), digest(wire).hex() if wire else ""]
    return out
