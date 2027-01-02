#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare public Tiny node checkpoints offline, after the owner has stopped."""

import argparse
from contextlib import ExitStack, closing
import fcntl
import json
import os
from pathlib import Path
import stat
import struct

from packing import tree
from payload import natural
from restart_votes import Electorates, audit, digest, preserve, require, sealed

GENESIS = bytes.fromhex("a3911afe863a4743796d1c1cb162b49d3bc56a2c88bcab0304320588b84bedea")
PROFILE = struct.pack("<IIIQQQQI", 2, 12, 3, 50000000, 1000000000, 10000000, 20000000, 32)
TIP_SIZE = 213


def replay_mutations(rows, payload):
    """Apply one complete journal payload in wire order, including repeated replacements."""
    at = 0

    def field():
        """Check each unsigned length against this transaction before slicing."""
        nonlocal at
        require(at + 8 <= len(payload), "short mutation length")
        size, = struct.unpack_from("<Q", payload, at)
        at += 8
        require(size <= len(payload) - at, "short mutation field")
        at += size
        return payload[at-size:at]

    # Tag one is an upsert. Tag zero is immutable even within one transaction.
    while at < len(payload):
        tag = payload[at]
        at += 1
        require(tag in (0, 1), "mutation tag")
        key, value = field(), field()
        require(tag or key not in rows, "duplicate insert")
        rows[key] = value


def replay_native(log, store_id, trusted_tip, *, capture=None):
    """Read only the exact externally pinned history and reconstruct every link."""
    anchor = b"RXT1" + store_id + bytes(48) + digest(b"")
    previous = anchor + digest(anchor)
    generation = offset = 0
    limit = os.fstat(log).st_size
    require(limit == int.from_bytes(trusted_tip[109:117], "little"), "log extent")
    rows = {}
    # Every record must fit inside the trusted extent and authenticate its own end.
    while offset < limit:
        header = os.read(log, TIP_SIZE)
        require(len(header) == TIP_SIZE, "short header")
        require(sealed(header)[:101] == anchor[:101], "header identity")
        number, end = struct.unpack_from("<QQ", header, 101)
        require(number == generation + 1 and header[117:149] == previous[-32:], "header chain")
        offset += TIP_SIZE
        require(offset < end <= limit, "transaction extent")
        payload = bytearray()
        # Bound each system read independently of the unverified transaction length.
        while offset < end:
            part = os.read(log, min(end - offset, 1 << 20))
            require(part, "short payload")
            payload.extend(part)
            offset += len(part)
        require(digest(payload) == header[149:181], "payload digest")
        replay_mutations(rows, bytes(payload))
        # Retain exactly the verified wire bytes only for a requested snapshot.
        if capture is not None:
            capture.extend(header)
            capture.extend(payload)
        previous, generation = header, number
    require(previous == trusted_tip and not os.read(log, 1), "trusted head")
    return rows


def read_native_stopped(directory, *, store_id, trusted_tip, include_files=False):
    """Inspect an isolated full store under a trusted parent with independently supplied pins."""
    require(type(store_id) is bytes and len(store_id) == 97 and store_id[-1] == 0, "full store ID")
    require(type(trusted_tip) is bytes and len(trusted_tip) == TIP_SIZE, "trusted tip length")
    require(sealed(trusted_tip)[:101] == b"RXT1" + store_id, "trusted identity")
    with ExitStack() as stack:
        def acquire(name, parent=None, *, folder=False):
            """Register every checked close before validating the descriptor."""
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(name, flags | (os.O_DIRECTORY if folder else 0), dir_fd=parent)
            stack.callback(os.close, fd)
            # Never admit a linked or special member, including the permanent gate.
            if not folder:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "archive member")
            return fd

        # Exclude an outer owner first, then a direct journal writer. Release in reverse order.
        owner = acquire(directory, folder=True)
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(set(os.listdir(owner)) == {"db"}, "owner inventory")
        db = acquire("db", owner, folder=True)
        gate = acquire("lock", db)
        fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.fstat(gate).st_size == 0, "nonempty gate")
        require(set(os.listdir(db)) == {"lock", "log", "tip"}, "native inventory")
        tip = acquire("tip", db)
        head = os.read(tip, TIP_SIZE + 1)
        require(head == trusted_tip, "tip mismatch")
        log = acquire("log", db)
        # Ordinary audits stream the history without retaining a second copy.
        if not include_files:
            return replay_native(log, store_id, trusted_tip)

        # The gate was checked empty. Capture the log during replay under both locks.
        raw = bytearray()
        rows = replay_native(log, store_id, trusted_tip, capture=raw)
        members = {"db/lock": b"", "db/log": bytes(raw), "db/tip": head}
        sizes = {name: len(data) for name, data in members.items()}
        return rows, members, sizes


def read_stopped(directory, *, include_file=False):
    """Exclude the native owner before opening any database descriptor."""
    import sqlite3

    lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    # Do not let an audit hold a shared SQLite lock against a running writer.
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = directory / "node.sqlite"
        require(db.is_file() and not db.is_symlink(), "missing regular archive")
        # Never interpret a hot journal or skip uncheckpointed WAL contents.
        for suffix in ("-journal", "-wal", "-shm"):
            require(not os.path.lexists(str(db) + suffix), "archive needs owner recovery")
        uri = db.absolute().as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=0)) as conn:
            require(conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity")
            rows = dict(conn.execute("SELECT k,v FROM main.rx"))
            require(all(isinstance(k, bytes) and isinstance(v, bytes) for k, v in rows.items()), "row types")
            return (rows, db.read_bytes()) if include_file else rows
    # Close the SQLite connection before releasing directory ownership.
    finally:
        os.close(lock)


def record(raw, header, target, root, anchor):
    """Rebuild a complete ordered RXB1 map independently of the node reader."""
    body = sealed(raw)
    require(body[:76] == b"RXB1" + PROFILE[:8] + target + root, "block identity")
    pos = 76

    def take(n):
        """Refuse truncated spans without padding or allocating declared sizes."""
        nonlocal pos
        require(n <= len(body) - pos, "truncated block")
        pos += n
        return body[pos-n:pos]

    def field():
        """Require minimal Appendix C lengths before reading a value."""
        first = take(1)[0]
        width = 8 - (255 - first).bit_length()
        suffix = take(width)
        n = ((first & (127 >> width)) << (8 * width)) | int.from_bytes(suffix, "little")
        require(natural(n) == bytes([first]) + suffix, "length encoding")
        return take(n)

    wire, sealer, facts = field(), field(), field()
    require(wire.startswith(header) and (wire == header) == anchor, "wire header")
    require((not sealer and not facts) if anchor else len(sealer) in (32, 33) and len(facts) % 32 == 0,
            "transition facts")
    count = int.from_bytes(take(8), "little")
    state, previous = {}, b""
    # Preserve exact key order, empty values and every long value.
    for _ in range(count):
        key = take(31)
        require(key > previous, "state order")
        state[key] = field()
        previous = key
    require(pos == len(body) and tree(state)[0] == root, "posterior commitment")
    return state, wire, sealer, facts


def decode(raw, header, target, root, anchor):
    """Expose the map and wire to the ordinary checkpoint verifier."""
    return record(raw, header, target, root, anchor)[:2]


def descends(history, child, ancestor):
    """Follow strictly older parents from a validated insertion sequence."""
    # The genesis entry terminates every checked path.
    while child != ancestor:
        child = history[child]["parent"]
        # The requested ancestor may be on another fork.
        if child is None:
            return False
    return True


def inspect(rows, level="3", require_votes=False, *, expected_genesis=GENESIS, rotating=False):
    """Verify all accepted versions and produce a portable commitment summary."""
    catalog = sealed(rows[b"M"])
    require(len(catalog) == 173 and catalog[:52] == b"RXM1" + PROFILE, "Tiny catalog")
    count, revision, observed = struct.unpack_from("<QQQ", catalog, 52)
    require(0 < count <= len(rows) and count + observed <= revision and catalog[172] < 2, "counters")
    require(catalog[76:108] == expected_genesis, "trusted genesis")
    best, final = catalog[108:140].hex(), catalog[140:172].hex()
    clock = sealed(rows[b"T"])
    require(len(clock) == 8, "custody clock")
    history, headers, wires = {}, {}, {}
    snapshots = {} if rotating else None
    # Recompute every retained commitment, including nonselected siblings.
    for i in range(count):
        key = b"I" + struct.pack("<Q", i)
        entry = sealed(rows[key])
        require(len(entry) == 41 and entry[:9] == key, "acceptance index")
        target = entry[9:]
        require(target.hex() not in history, "duplicate block")
        link = sealed(rows[b"H" + target])
        root, header = link[:32], link[64:]
        require(len(header) >= 297 and digest(header) == target, "signed header")
        raw = rows[b"B" + target]
        require(link[32:64] == raw[-32:], "record checksum binding")
        state, wire = decode(raw, header, target, root, i == 0)
        slot = int.from_bytes(header[96:100], "little")
        parent = header[:32].hex()
        # The public Tiny anchor authenticates the initial validator roster.
        if i == 0:
            require(target == expected_genesis and header[32:64] == root and slot == 0, "anchor")
            prefix = b"RXN1"
            positions = [j for j in range(6) if digest(prefix + bytes([j]) + raw) == rows[b"RXN1"]]
            require(len(positions) == 1, "node identity")
            position = positions[0]
            roster = state[bytes([8]) + bytes(30)]
            require(len(roster) == 2017 and roster[0] == 6, "Tiny roster")
            parent = None
        # A child must bind its actual parent, never just a matching state root.
        else:
            require(parent in history and history[parent]["slot"] < slot, "parent order")
            require(history[parent]["root"] == header[32:64].hex(), "prior commitment")
        # Retain only root-verified C(8) and the true parent for roster replay.
        if rotating:
            require(bytes([8]) + bytes(30) in state, "missing active roster")
            snapshots[target] = (header[:32] if i else None, state[bytes([8]) + bytes(30)])
        history[target.hex()] = dict(slot=slot, parent=parent, root=root.hex(), record=raw[-32:].hex())
        headers[target] = header + root
        wires[digest(wire)] = digest(header[:-96])
    require(best in history and final in history and descends(history, best, final), "head ancestry")
    # Reject orphaned or extra immutable records even when all referenced rows exist.
    for tag, size in ((b"I", 9), (b"B", 33), (b"H", 33)):
        require(sum(len(k) == size and k.startswith(tag) for k in rows) == count, "archive coverage")
    sets = Electorates(expected_genesis, roster, snapshots)
    safety = audit(rows, headers, wires, expected_genesis, position, roster, revision, final, level, require_votes, sets)
    result = dict(position=position, revision=revision, observed=observed, clock=int.from_bytes(clock, "little"),
                  best=best, finalized=final, history=history, safety=safety)
    # Keep the original fixed-profile summary schema unchanged.
    if rotating:
        result["rosters"] = sets.orders
    return result


def orders(node):
    """Normalize JSON object keys back to integer voting set IDs."""
    return {int(k): v for k, v in node.get("rosters", {}).items()}


def compare(old, new):
    """Keep immutable records, previous finality and irreversible signing outcomes."""
    require(old["position"] == new["position"], "different node")
    # JSON summaries use decimal object keys for the numeric set IDs.
    if "rosters" in old or "rosters" in new:
        require("rosters" in old and "rosters" in new, "different roster modes")
        after = orders(new)
        require(all(after.get(k) == v for k, v in orders(old).items()), "changed voting assignment")
    # A best-head reorganization is legitimate, reverting finality is not.
    for name in ("revision", "observed", "clock"):
        require(old[name] <= new[name], "regressed " + name)
    prior = list(old["history"].items())
    require(list(new["history"].items())[:len(prior)] == prior, "old commitment or order changed")
    require(descends(new["history"], new["finalized"], old["finalized"]), "reverted finality")
    preserve(old["safety"], new["safety"])


def missing(nodes):
    """Report local completed votes absent from each peer's received ballot index."""
    complete = {}
    # G keys contain the signer, set, round and phase.
    for node in nodes:
        assignments = orders(node)
        # Only completed prevotes and precommits belong in the peer manifest.
        for address, (_, signature) in node["safety"]["votes"].items():
            key = bytes.fromhex(address)
            phase = key[49]
            # Pending reservations and primary proposals are never gossiped as ballots.
            if signature and phase in (1, 2):
                number, rnd = struct.unpack_from("<QQ", key, 33)
                voter = node["position"]
                # A manifest slot is a voting position, independent of the owner directory.
                if "rosters" in node:
                    voter = assignments[number].index(voter)
                slot = voter + 6 * (phase - 1)
                name = b"L" + key[33:49] + struct.pack("<HB", slot, 0)
                complete[name.hex()] = ([number] if "rosters" in node else []) + [rnd, phase, node["position"]]
    result = {}
    # Preserve the receiving position even when its received set is empty.
    for node in nodes:
        absent = complete.keys() - node["safety"]["ballots"].keys()
        # Omit peers with complete coverage.
        if absent:
            result[node["position"]] = sorted(complete[k] for k in absent)
    return result


def shortfalls(nodes):
    """Count distinct received voters against the necessary Tiny threshold."""
    rounds = set()
    seen = {}
    # Include active rounds even if every incoming ballot is missing.
    for node in nodes:
        safety = node["safety"]
        cursor = safety["cursor"]
        # A genesis-only archive has no current vote round.
        if cursor:
            rounds.add(tuple(cursor))
        # Include rounds known only from a local signed intent.
        for key in safety["votes"]:
            rounds.add(struct.unpack_from("<QQ", bytes.fromhex(key), 33))
        # Group verified L rows by receiver, round and phase.
        for key in safety["ballots"]:
            raw = bytes.fromhex(key)
            election = struct.unpack_from("<QQ", raw, 1)
            slot = int.from_bytes(raw[17:19], "little")
            rounds.add(election)
            seen.setdefault((node["position"], election, 1 + slot // 6), set()).add(slot % 6)
    result = {}
    # Fewer than five distinct voters cannot form a quorum in this fixture.
    for election in sorted(rounds):
        # Prevotes and precommits must reach the threshold independently.
        for phase in (1, 2):
            # Report even an entirely absent phase for a known round.
            for node in nodes:
                pos = node["position"]
                count = len(seen.get((pos, election, phase), ()))
                # Sufficient voter count alone cannot prove ancestry support.
                if count < 5:
                    prefix = list(election) if "rosters" in node else [election[1]]
                    result.setdefault(pos, []).append(prefix + [phase, count])
    return result


def backing(nodes):
    """Match verified vote addresses to completed local responses across a panel."""
    observed, completed = set(), set()
    # Peer indexes and compact proofs can include signatures absent at the signer.
    for node in nodes:
        safety = node["safety"]
        observed.update(safety["signed"])
        # Remove only the G prefix, keeping the public key, set, round and phase.
        for key, (_, response) in safety["votes"].items():
            # A pending reservation has not durably recorded a response.
            if response:
                completed.add(key[2:])
    gaps = {}
    # Use the verified public key even if all its local vote rows are gone.
    for address in sorted(observed - completed):
        number, rnd, phase = struct.unpack("<QQB", bytes.fromhex(address[64:]))
        gaps.setdefault(address[:64], []).append([number, rnd, phase])
    return {key: sorted(items) for key, items in gaps.items()}


def same_signing(old, new):
    """Check that the node retained exactly its original local signing outcomes."""
    # A new pending binding is a change even if no signature was released.
    for field in ("votes", "proposals", "watermark"):
        require(old["safety"][field] == new["safety"][field], "changed local " + field)


def agreement(nodes):
    """Check all six public identities at their common hard-finalized target."""
    require(sorted(n["position"] for n in nodes) == list(range(6)), "six distinct positions required")
    require(len({n["finalized"] for n in nodes}) == 1, "different finality")
    first = nodes[0]
    target = first["finalized"]
    roots, signatures = {}, {}
    total = 0
    # Compare overlapping signed histories without requiring equal best heads.
    for node in nodes:
        require(orders(node) == orders(first), "different voting assignments")
        total += node["safety"]["checked"]
        # A given signed block must have one posterior on every machine.
        for key, block in node["history"].items():
            require(roots.setdefault(key, block) == block, "different signed record")
        # Count independent sightings but reject two responses to the same vote.
        for key, value in node["safety"]["signed"].items():
            require(signatures.setdefault(key, value) == value, "cross-node signing conflict")
    return dict(finalized=target, root=roots[target]["root"], slot=roots[target]["slot"],
                best_slots=[n["history"][n["best"]]["slot"] for n in nodes],
                checked_signatures=total, unique_votes=len(signatures), missing=missing(nodes),
                below_threshold=shortfalls(nodes))


def summary(snapshot):
    """Expose counts and commitments without printing raw archive records."""
    return dict(position=snapshot["position"], revision=snapshot["revision"],
                versions=len(snapshot["history"]), best=snapshot["best"],
                finalized=snapshot["finalized"], votes=len(snapshot["safety"]["votes"]))


# Never poll live nodes. The caller supplies one stopped directory or a full panel.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--require-votes", action="store_true")
    parser.add_argument("--panel", action="store_true")
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--backing", choices=("report", "require"))
    parser.add_argument("--unchanged-signing", action="store_true")
    args = parser.parse_args()
    # Local backing needs the full roster, while a signing comparison needs a prefix.
    if args.backing and not args.panel:
        parser.error("--backing needs --panel")
    # Refuse to silently skip a requested restart comparison.
    if args.unchanged_signing and not args.before:
        parser.error("--unchanged-signing needs --before")
    paths = [args.directory / str(i) for i in range(6)] if args.panel else [args.directory]
    snapshots = [inspect(read_stopped(p), args.level, args.require_votes) for p in paths]
    # Require panel directories to correspond to the node position, even on first capture.
    if args.panel:
        require([n["position"] for n in snapshots] == list(range(6)), "misplaced public identity")
    result = agreement(snapshots) if args.panel else summary(snapshots[0])
    # Agreement has already rejected conflicting responses at a signing address.
    if args.backing:
        result["unbacked"] = backing(snapshots)
        require(args.backing != "require" or not result["unbacked"], "observed vote without local response")
    # Compare only after independently validating every later archive.
    if args.before:
        # A cold start may begin with different finalized heads across positions.
        if args.panel and args.before.is_dir():
            prior = [inspect(read_stopped(args.before / str(i)), args.level, args.require_votes)
                     for i in range(6)]
        # Keep accepting trusted JSON summaries from the original checker.
        else:
            prior = json.loads(args.before.read_text())
        # Preserve the ordinal binding even if an operator swaps two directories.
        for old, new in zip(prior, snapshots, strict=True):
            compare(old, new)
            # Proof-only recovery may learn remote signatures while signing nothing.
            if args.unchanged_signing:
                same_signing(old, new)
    # Keep the original checkpoint immutable for later comparisons.
    if args.save:
        with args.save.open("x") as out:
            json.dump(snapshots, out)
    print(json.dumps(result))
