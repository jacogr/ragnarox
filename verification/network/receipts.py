#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline replay of owner five's exact RXD1 CE 138 responses. Never sign."""

import argparse
import ctypes as c
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import MappingProxyType, SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "storage"))
from audit_replay import TRACE, TARGET, VALID, checked
from restart import inspect, read_stopped, record
from restart_votes import sealed
from reportbranch import HERE, ROOT, View, key, package, verify, views
from auditing import audit_library
from shardproof import digest, prove, recover, require


def manifest(path, copies=None):
    """Preserve the historical archive and optional regression-copy interface."""
    archives, _ = historical(path, copies)
    return archives


def historical(path, copies=None):
    """Read the fixed SQLite fixture once and keep its verified diagnostic bytes."""
    diagnostics = {}
    required = {"5.raw", "5.err", "shards.json", "receipts.json", "lifecycle.json", "bundle",
                "layout", "epoch", "report.json", "stopped/node.sqlite", "partial/node.sqlite", "5/node.sqlite"}
    found = set()
    archives = {}
    # Ignore unrelated outputs such as optional summaries. Never trust a path from the manifest.
    for line in (path / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split()
        # Check each required entry exactly once.
        if name in required:
            file = path / name
            # Database bytes must be read under the same lock as the integrity check.
            if file.name == "node.sqlite":
                archives[file.parent.name], data = read_stopped(file.parent, include_file=True)
            # Other files are the stopped controller's diagnostic outputs.
            else:
                data = file.read_bytes()
                diagnostics[name] = data
            require(name not in found and sha256(data).hexdigest() == expected, name)
            # Regression inputs must use these same locked archive bytes.
            if copies is not None:
                copies[name] = data
            found.add(name)
    require(found == required, "missing capture checksums")
    return archives, MappingProxyType(diagnostics)


def history(rows, level):
    """Restore the three exact historical states and the canonical fixture package."""
    summary = inspect(rows, level, True)

    def opened(target):
        """Use only previously checked immutable headers, bodies and roots."""
        link = sealed(rows[b"H" + target])
        fields = record(rows[b"B" + target], link[64:], target, link[:32], False)
        return link[64:], link[:32], fields

    header, _, (post, release, sealer, _) = opened(TARGET)
    parent, prior_root, (prior, signed, _, _) = opened(header[:32])
    lookup, anchor, (state, _, _, _) = opened(parent[:32])
    require(summary["position"] == 5 and lookup[96:100] == bytes([1, 0, 0, 0]), "owner or lookup")
    roster, assignment = prior[key(8)], prior[key(10)]
    keys = [roster[33+336*i:65+336*i] for i in range(6)]
    guarantee = assignment[2:-4]
    fields = [header[:32], roster, assignment, prior_root, release, sealer, post[key(6)][96:], guarantee, keys[5]]
    canonical = package(SimpleNamespace(headers=[lookup], root=anchor, state=state))
    require(digest(canonical) == guarantee[:32] and guarantee[32:36] == struct.pack("<I", len(canonical)),
            "wrong work package")
    records = sorted(state.keys() - {key(i) for i in range(1, 17)})
    require(len(records) == 3, "service history")
    service = [value for k in records for value in (k, state[k])] + [parent[:32], anchor]

    # RXD1 uses a 297-byte fallback header, three empty lists and five 67-byte assurance rows.
    require(release[297:301] == bytes([0, 0, 0, 5]) and len(release) == 639, "release shape")
    assurers = {}
    # rx_status verifies these signatures against the original parent before recovery.
    for i in range(5):
        bits, signer = struct.unpack_from("<BH", release, 301 + 67*i)
        require(bits == 2 and signer == i, "core one assurance")
        assurers[keys[i]] = i
    return fields, service, canonical, assurers, signed[297:]


def evidence(rows, fields, audit):
    """Authenticate the assurance set and bind the local signed judgment to its prefix."""
    prefix = list(fields)
    status = c.create_string_buffer(2)
    require(audit.rx_status(views(*prefix), len(prefix), status), "release admission")
    count = sum(k.startswith(b"NAE1") for k in rows)
    # The shared archive replay already checked every signature and reservation.
    for i in range(count):
        raw = sealed(rows[b"NAE1" + TARGET + struct.pack("<H", i)])
        revision, _, _, kind, _ = struct.unpack_from("<QQ32sBI", raw, 42)
        body = raw[95:]
        # Select the actual signer even when another node relayed a statement.
        if kind == 145 and body[4:6] == b"\x05\x00":
            return prefix, body, i, revision
        prefix.extend((bytes([kind]), body))
        require(audit.rx_status(views(*prefix), len(prefix), status), "signed evidence prefix")
    raise ValueError("missing local judgment")


def raw_events(members):
    """Separate the captured application frames from interleaved head samples."""
    wire = members["5.raw"]
    head = bytearray()
    events, frames = [], []
    pos = stamp = revision = 0
    # Only the CE 138 event has trailing bytes. The other records are fixed size.
    while pos < len(wire):
        record = wire[pos:pos+152]
        pos += 152
        when, rev, kind = struct.unpack_from("<QQQ", record)
        require(when >= stamp and rev >= revision, "out-of-order trace")
        stamp, revision = when, rev
        # The third word in a head sample is its bounded observation count.
        if kind <= 18:
            head.extend(record)
            continue
        require(kind in (138, 139, 145), "unexpected diagnostic event")
        peer, root, lookup, count, index, valid, vote = struct.unpack_from("<32s32s32sQQQQ", record, 24)
        events.append([stamp, rev, kind, peer.hex(), root.hex(), lookup.hex(), count, index, valid, vote])
        # Execution and release events have no response payload.
        if kind == 138:
            request, chunk, size = struct.unpack_from("<34s90sQ", wire, pos)
            pos += 132
            require(33 <= size <= 427 and pos + size <= len(wire), "captured proof extent")
            frames.append((peer, request, chunk, wire[pos:pos+size]))
            pos += size
    require(pos == len(wire) and head == members["5.err"], "head trace")
    require(events == json.loads(members["shards.json"].decode()), "shard trace")
    return events, frames, [(t, r) for t, r, *_ in TRACE.iter_unpack(head)]


def checkpoint(rows, level):
    """Require the original Tiny owner before the guarantee and audit duties exist."""
    initial = inspect(rows, level, True)
    history = initial["history"]
    require(initial["position"] == 5 and [h["slot"] for h in history.values()] == [0, 1]
            and history[initial["best"]]["slot"] == 1, "initial checkpoint")
    require(not any(k.startswith((b"NAE1", b"NAC1", b"NAS1")) for k in rows), "initial evidence")
    return initial["revision"]


def timeline(samples, life, stopped, partial, rows, assurers):
    """Bound each restart by the revisions that the controller actually observed."""
    # A sample exactly at a launch can belong to either side of the millisecond.
    for stamp, revision in samples:
        require(stamp >= life[6][1] or revision <= stopped, "before partial launch")
        require(stamp <= life[6][1] or revision >= stopped, "behind stopped checkpoint")
        require(stamp >= life[7][1] or revision <= partial, "before final launch")
        require(stamp <= life[7][1] or revision >= partial, "behind partial checkpoint")

    # A forwarding peer can differ from the author. Bound a launch only by rows
    # actually delivered by that peer, using the first sample containing the row.
    launches = {peer: start for peer, start, _ in life[-3:]}
    bounded = set()
    # Iterate verified events independently of their signer and journal order.
    for name, value in rows.items():
        # Only the verified evidence journal records the delivering peer.
        if not name.startswith(b"NAE1"):
            continue
        revision, _, peer = struct.unpack_from("<QQ32s", sealed(value), 42)
        source = assurers.get(peer)
        # Only these three peers rejoin after partial recovery.
        if source in launches:
            observed = next((t for t, r in samples if r >= revision), None)
            # Later rows may fall beyond the last sample. Require a bound per peer below.
            if observed is not None:
                require(launches[source] <= observed, "delivery before launch")
                bounded.add(source)
    require(bounded == launches.keys(), "unverified peer timing")


def captures(members, assurers, root, lookup, owner, vote_index, vote_rev, partial_rev, stopped, rows):
    """Match every JSON receipt to the binary trace and its authenticated coordinate."""
    events, frames, samples = raw_events(members)
    receipts = json.loads(members["receipts.json"].decode())
    require(len(receipts) == len(frames) == 5, "receipt count")
    require([e[2] for e in events] == [138]*5 + [139, 145], "recovery order")
    require([e[6] for e in events] == [1, 2, 1, 2, 3, 3, 3], "per-process threshold")
    require(all(e[4:6] == [root.hex(), lookup.hex()] for e in events), "historical anchor")
    unset = (1 << 64) - 1
    # Owner five has two separate attempts. Never combine observations across restart.
    for i, (entry, frame) in enumerate(zip(receipts, frames)):
        timestamp, revision, _, _, _, _, count, index, valid, vote = events[i]
        require(entry["session"] == (2 if i < 2 else 3), "capture session")
        require((timestamp, revision, count, index) ==
                (entry["monotonic_ms"], entry["revision"], entry["count"], entry["index"]), "capture metadata")
        require((valid, vote) == (0, unset), "premature local verdict")
        require(tuple(entry[k] for k in ("sourceEd", "request", "chunk", "justification")) ==
                tuple(field.hex() for field in frame), "captured body")
        require(prove(root, assurers, frame) == index, "wrong historical index")
    require(set(frames[:2]) == set(frames[2:4]) and
            {assurers[f[0]] for f in frames[:2]} == {1, 2} and assurers[frames[4][0]] == 4, "reacquired set")
    require(events[1][1] <= partial_rev <= events[2][1], "partial checkpoint")
    require(events[5][8:] == [1, unset] and events[6][8:] == [1, vote_index], "execution and release")
    require(events[5][7] == events[6][7] == events[4][7], "execution shard")
    require(events[5][3] == events[6][3] == owner.hex(), "execution owner")
    require(events[5][1] < vote_rev == events[6][1], "release revision")
    require(len({event[7] for event in events[2:5]}) == 3, "distinct recovery coordinates")
    life = json.loads(members["lifecycle.json"].decode())
    require([item[0] for item in life] == [1, 2, 0, 3, 4, 5, 5, 5, 4, 0, 3], "recovery schedule")
    timeline(samples, life, stopped, partial_rev, rows, assurers)
    require(all(start <= ready for _, start, ready in life) and
            all(a[2] <= b[1] for a, b in zip(life, life[1:])), "overlapping startup markers")
    # The controller can observe readiness after traffic starts. Use the pre-spawn
    # timestamps to check session labels independently of the receipts.
    require(life[6][1] <= events[0][0] and events[1][0] < life[7][1], "partial session")
    require(life[7][1] <= events[2][0] and events[3][0] < life[8][1], "restarted session")
    require(life[8][1] <= events[4][0] and events[6][0] < life[9][1], "recovery timing")
    return frames, life[9][1] - events[6][0]


def decoder(directory, level, fields):
    """Use only the recovery entry point of the existing delivery bridge."""
    path = directory / "delivery"
    path.mkdir()
    lib = verify.build_library(path, HERE / "delivery.xlls", [], level=level,
                               libraries=(ROOT / "build/storage/sqlite3.o",))
    lib.rx_recover.argtypes = [c.c_bool, c.POINTER(View), c.c_uint64, c.c_void_p]
    lib.rx_recover.restype = c.c_bool

    def decode(rows):
        """Detect premature publication, including writes on an error path."""
        args = fields[:3] + [body for row in rows for body in row]
        sentinel = bytes([0x5A]) * 265
        output = c.create_string_buffer(sentinel, len(sentinel))
        ok = lib.rx_recover(False, views(*args), len(rows), output)
        # A partial set can be accepted but cannot expose a reconstructed bundle.
        if not ok or len(rows) < 3:
            require(output.raw == sentinel, "premature output")
        return ok, output.raw

    return decode


def changed(data):
    """Change one bit without changing the message size."""
    return bytes([data[0] ^ 1]) + data[1:]


def invalid(rows):
    """Corrupt one binding or frame at a time, keeping the other responses intact."""
    yield [rows[0], rows[0]]
    yield [rows[0], rows[1], rows[0]]
    # Exercise every physical input slot and path depth.
    for i, (peer, request, chunk, proof) in enumerate(rows):
        wrong = rows[(i + 1) % 3][0]
        # Include wrong owners, root/index substitution, chunk loss and malformed tagged paths.
        for bad in ((wrong, request, chunk, proof), (peer, changed(request), chunk, proof),
                    (peer, request[:-2] + b"\x08\x00", chunk, proof), (peer, request, changed(chunk), proof),
                    (peer, request, chunk[:-1], proof), (peer, request, chunk, changed(proof)),
                    (peer, request, chunk, proof[:-1]), (peer, request, chunk, proof + b"\x00"),
                    (peer, request, chunk, proof[:-1] + b"\x01"), (peer, request, chunk, proof[:1] + changed(proof[1:]))):
            yield rows[:i] + [bad] + rows[i+1:]


def reconstruct(decode, root, assurers, frames, canonical):
    """Require identical native and independent results before historical execution."""
    require(decode(frames[:2])[0], "invalid original partial set")
    rows = frames[2:]
    # Retain exactly the native result from the post-restart capture order.
    accepted, original = decode(rows)
    require(accepted and original == canonical, "captured reconstruction")
    # Recover every possible arrival order independently of that first result.
    for order in permutations(rows):
        ok, bundle = decode(order)
        require(ok and recover(root, assurers, order) == bundle == canonical, "bundle disagreement")
    # The independent decoder requires threshold. The native bridge stages partial input.
    for count in range(3):
        require(decode(rows[:count])[0], "valid partial set")
        # A complete result from fewer than three positions would violate the threshold.
        try:
            recover(root, assurers, rows[:count])
        # Only the expected threshold error counts as a valid rejection.
        except ValueError as error:
            require(str(error) == "insufficient shards", "wrong partial failure")
        # Returning any result would publish from too few shards.
        else:
            raise ValueError("premature reconstruction")
    # Reject duplicate, misbound and damaged evidence independently in both implementations.
    for bad in invalid(rows):
        require(not decode(bad)[0], "native invalid acceptance")
        # A mutation must fail before returning any bytes.
        try:
            recover(root, assurers, bad)
        # Move on only after an independent rejection.
        except ValueError:
            continue
        raise ValueError("independent invalid acceptance")
    return original


def evaluate(lib, prefix, service, bundle, local):
    """Re-execute with the pre-release observations and only the recorded signature."""
    def judgment(data, history=service, signature=b""):
        """Request the message bytes or check an existing signature. No signing callback."""
        args = views(*prefix, *history, data, signature)
        output = c.create_string_buffer(103)
        return output.raw if lib.rx_judge(args, len(prefix), output) else b""

    signature = local[-64:]
    require(judgment(bundle)[:41] == VALID, "historical signing message")
    require(judgment(bundle, signature=signature) == local, "historical judgment")
    require(not judgment(bundle, signature=changed(signature)), "altered signature")
    # Missing, substituted, short or overlong input cannot authorize a judgment.
    for bad in (b"", changed(bundle), bundle[:-1], bundle + b"\x00"):
        require(not judgment(bad), "altered bundle")
    # Both the lookup header and prior state commitment are mandatory.
    for index in (6, 7):
        wrong = service.copy()
        wrong[index] = changed(wrong[index])
        require(not judgment(bundle, wrong), "altered service anchor")


def replay(path, level):
    """Keep the original directory command specific to historical captures."""
    archives, members = historical(path)
    return replay_inputs(archives, members, level)


def replay_inputs(archives, members, level):
    """Validate the stopped chain and responses using only previously verified inputs."""
    # The shared audit adapter also accepts paths for older panel callers.
    trace = members["5.err"]
    require(type(trace) is bytes, "frozen trace")
    stopped = checkpoint(archives["stopped"], level)
    prior, rows = archives["partial"], archives["5"]
    partial = checked(prior, level, archives["stopped"], None)
    final = checked(rows, level, prior, trace)
    require(partial["signing"] == {240: "complete", 145: "absent"} and
            partial["quorum_revision"] is None, "premature local vote or quorum")
    require(final["signing"][145] == "complete" and final["best"] == final["finalized"] == TARGET.hex(),
            "incomplete recovery")
    # Storage derives quorum from the fifth distinct verified positive in the release journal.
    # This capture must also contain samples of both subsequent head changes.
    quorum = final["quorum_revision"]
    selected, finalized = final["first_observed_selection"], final["first_observed_final"]
    require(None not in (quorum, selected, finalized) and quorum < selected <= finalized,
            "missing or premature observed heads")
    fields, service, canonical, assurers, signed = history(rows, level)
    layout = members["layout"]
    require(layout[:4] == b"RXL1" and layout[2428:2436] == struct.pack("<Q", int(members["epoch"].decode())),
            "layout or epoch")
    require(layout[2436:] == b"RXD1" + struct.pack("<H", len(signed)) + signed + bytes(2), "guarantee input")
    require(members["bundle"] == canonical, "canonical package")
    root = fields[7][36:68]
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        lib = audit_library(Path(directory), "-O" + level)
        prefix, vote, index, revision = evidence(rows, fields, lib)
        frames, lead = captures(members, assurers, root, service[6], fields[8], index, revision,
                                partial["revision"], stopped, rows)
        decode = decoder(Path(directory), "-O" + level, fields)
        bundle = reconstruct(decode, root, assurers, frames, canonical)
        evaluate(lib, prefix, service, bundle, vote)
    return dict(level=level, bundle=digest(bundle).hex(), erasure=root.hex(),
                owners=[assurers[frame[0]] for frame in frames[2:]], vote_index=index, vote_revision=revision,
                before_guarantor_ms=lead, quorum=quorum, selection=selected, final=finalized)


# Never build, bind or read archives on import.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    options = parser.parse_args()
    print(json.dumps(replay(options.directory, options.level), sort_keys=True))
