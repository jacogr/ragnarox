#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify stopped public Tiny audit records for the single slot-three fixture."""

import argparse
import ctypes as c
from functools import lru_cache
import json
from pathlib import Path
import struct
import sys
import tempfile

from restart import GENESIS, compare, inspect, read_stopped, record
from restart_votes import BUILD, digest, require, sealed, verify, verify_all

sys.path.insert(0, str(BUILD.parent / "verification/crypto"))
import bander
from bandercheck import View, views

TARGET = bytes.fromhex("600824eefd4d05393288484574edce9ab0374bfd68a905948dd5c0b7e9953882")
ROOT = bytes.fromhex("0154fe908429502cbdfc1e5fbe742b1f9ae085af5f1d7672c140066bb17b8782")
REPORT = bytes.fromhex("128f030ee54d561cf6d9e0376ebf1d27ea560ed9eaaed373604c7f6bbe187c95")
ANNOUNCE = b"jam_announce\x00\x01\x00" + REPORT + TARGET
VALID = b"jam_valid" + REPORT
COUNT = b"NAC1" + TARGET
TRACE = struct.Struct("<QQQ32s32s32s32s")


@lru_cache(maxsize=2)
def linked(level):
    """Use the repository's seal and duty verification on the historical keys."""
    roots = [x for path in ("audit", "stf", "types", "codecs", "lib/crypto")
             for x in ("-I", f"rx-{Path(path).name}={path}")]
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = verify.build_library(Path(tmp), Path(__file__).with_suffix(".xlls"), roots,
                                   level="-O" + level, libraries=(bander.build(),))
        lib.rx_audit_history.argtypes = [c.POINTER(View), c.c_uint64, c.c_uint64]
        lib.rx_audit_history.restype = c.c_bool
        return lib


def context(rows, snapshot, level):
    """Bind the accumulated digest to the single prior assignment and service history."""
    def block(target):
        """Decode against the exact header and posterior already checked by inspect."""
        link = sealed(rows[b"H" + target])
        return link[64:], record(rows[b"B" + target], link[64:], target, link[:32], target == GENESIS)

    def chapter(state, index):
        """Select one fixed state chapter."""
        return state[bytes([index]) + bytes(30)]

    history = snapshot["history"]
    require(len(history) == 4 and [b["slot"] for b in history.values()] == list(range(4)), "fixture size")
    require(history[TARGET.hex()]["root"] == ROOT.hex(), "fixture posterior")
    header, (post, _, sealer, facts) = block(TARGET)
    parent, (prior, wire, _, _) = block(header[:32])
    service, _ = block(parent[:32])
    require(service[:32] == GENESIS and service[96:100] == bytes([1, 0, 0, 0]), "service history")
    roster = chapter(prior, 8)
    require(roster == chapter(post, 8) == chapter(block(GENESIS)[1][0], 8), "changed validators")
    keys = [roster[33 + 336*i:65 + 336*i] for i in range(6)]
    require(len(set(keys)) == 6, "duplicate public keys")
    assignment = chapter(prior, 10)
    require(assignment[:2] == b"\0\1" and assignment[-4:] == parent[96:100], "core one assignment")
    require(assignment[2:-4] in wire[len(parent):] and chapter(post, 10) == bytes(2), "guarantee")
    require(facts == REPORT, "accumulated report")
    # The pinned guarantee carries exactly two credentials after its slot.
    support = assignment[-141:-4]
    require(support[4] == 2 and digest(assignment[2:-141]) == REPORT, "guarantee suffix")
    fields = header, roster, chapter(prior, 6), sealer, assignment, TARGET, REPORT
    verify_history = linked(level).rx_audit_history
    require(verify_history(views(*fields, b"", b""), 6, 0), "seal or assignment")

    def duty(who, when, body):
        """Reconstruct the initial core set before accepting the signature."""
        require(verify_history(views(*fields, body[42:138], body[138:]), who, when), "initial duty")

    return keys, support, duty


def statement(kind, body, when, support, duty):
    """Extract the original signer, never the forwarding peer."""
    # The public announcement profile supports only the initial draw.
    if kind == 240:
        require(len(body) == 202 and body[:37] == b"RXAA1" + TARGET and body[39:42] == bytes(3),
                "announcement scope")
        who = int.from_bytes(body[37:39], "little")
        require(who < 6, "announcement index")
        duty(who, when, body)
        return who, ANNOUNCE
    require(kind == 145 and len(body) >= 103 and body[:4] == bytes(4), "judgment epoch")
    who, valid = struct.unpack_from("<HB", body, 4)
    require(who < 6 and valid <= 1 and body[-96:-64] == REPORT, "judgment scope")
    require(body[7:-96] == (b"" if valid else support), "judgment support")
    return who, VALID if valid else b"jam_invalid" + REPORT


def observations(rows, revision, owner, keys, support, duty, level):
    """Replay the append order and count each verified sign independently."""
    events = {k: v for k, v in rows.items() if k.startswith(b"NAE1")}
    require(len(events) <= 18, "unsupported event count")
    heads = [k for k in rows if k.startswith(b"NAC1")]
    require(heads == ([COUNT] if events else []), "detached evidence count")
    messages, seen, local, revisions = [], {}, {}, []
    last = 0
    # Sequence keys are dense even when unrelated writes advance the catalog.
    for index in range(len(events)):
        key = b"NAE1" + TARGET + struct.pack("<H", index)
        require(key in events, "missing event")
        raw = events[key]
        item = sealed(raw)
        require(len(item) >= 95 and item[:42] == b"RXE1" + key, "event identity")
        rev, when, peer, kind, size = struct.unpack_from("<QQ32sBI", item, 42)
        body = item[95:]
        require(last < rev <= revision and when >= 18 and peer in keys and size == len(body), "event metadata")
        who, message = statement(kind, body, when, support, duty)
        require((peer == keys[owner]) == (who == owner), "local peer and author disagree")
        require((who, message) not in seen, "duplicate evidence")
        seen[who, message] = rev
        messages.append((keys[who], message, body[-64:]))
        # Only the local publication path can introduce our own statement.
        if who == owner:
            require(kind == 240 or 240 in local, "local judgment without duty")
            require(message in (ANNOUNCE, VALID), "local release")
            local[kind] = body
        revisions.append(rev)
        last = rev
    # Bind the complete tail row, including its seal.
    if events:
        expected = b"RXC1" + COUNT + struct.pack("<HQ", len(events), last) + digest(raw)
        require(sealed(rows[COUNT]) == expected, "evidence head")
    verify_all(messages, level)
    return seen, local, revisions


def reservations(rows, key, local):
    """Match every local release to an irreversible, scoped signing record."""
    stored = {k: sealed(v) for k, v in rows.items() if k.startswith(b"NAS1")}
    result = {}
    # A reservation can survive a crash before any signature was available.
    for kind, scope, message in ((240, TARGET, ANNOUNCE), (145, REPORT, VALID)):
        name = b"NAS1" + key + bytes([kind]) + scope
        require(kind not in local or name in stored, "missing local reservation")
        # No local evidence requires no completion.
        if name not in stored:
            result[kind] = "absent"
            continue
        require(kind == 240 or 240 in local, "judgment reserved before duty")
        expected = b"RXR1" + name + digest(message) + local.get(kind, b"")
        require(stored.pop(name) == expected, "signing binding or completion")
        result[kind] = "complete" if kind in local else "pending"
    require(not stored, "unexpected signing scope")
    return result


def tally(seen):
    """Use only the quorum route. No ready tranche is implied by the log."""
    yes = {i: rev for (i, message), rev in seen.items() if message == VALID}
    no = {i for i, message in seen if message == b"jam_invalid" + REPORT}
    claims = {i for i, message in seen if message == ANNOUNCE}
    return dict(duties=sorted(claims), positives=sorted(yes), negatives=sorted(no),
                conflicts=sorted(no.intersection(yes)), mandatory=bool(no), disregard=len(no) >= 2,
                quorum_revision=sorted(yes.values())[4] if len(yes) >= 5 else None)


def observed(trace, parent, revisions, summary, quorum, journal):
    """Correlate the optional diagnostic samples with the durable log."""
    require(trace and len(trace) % TRACE.size == 0, "trace length")
    timestamp = revision = 0
    previous = None
    cursor = 0
    durable = None
    selected = finalized = None
    # Samples can omit intermediate revisions. Only report observed transitions.
    for stamp, rev, count, best, last, target, root in TRACE.iter_unpack(trace):
        require((target, root) == (TARGET, ROOT) and stamp >= timestamp, "trace identity")
        require(0 < rev <= summary["revision"] and rev >= revision, "trace order")
        require(sum(n <= rev for n in revisions) == count, "trace evidence")
        # A returning validator can retain an earlier final ancestor than its parent.
        while cursor < len(journal) and journal[cursor][0] <= rev:
            durable = journal[cursor][1]
            cursor += 1
        require(last == durable, "trace finality")
        require(best in (parent, TARGET) and (last != TARGET or best == TARGET), "trace ancestry")
        require(rev != revision or previous == (best, last), "conflicting trace revision")
        require(selected is None or best == TARGET, "regressed selection")
        # A sample of the last revision must match the archived heads.
        if rev == summary["revision"]:
            require((best.hex(), last.hex()) == (summary["best"], summary["finalized"]), "trace endpoint")
        previous = best, last
        # A sampled selection must follow sufficient verified positive evidence.
        if best == TARGET:
            require(quorum is not None and rev > quorum, "early selection")
            selected = selected or rev
        # A trace cannot retract a durably finalized head.
        if last == TARGET:
            finalized = finalized or rev
        timestamp, revision = stamp, rev
    return dict(first_observed_selection=selected, first_observed_final=finalized)


def replay(rows, summary, level, trace=None):
    """Check one fixed single-report archive after ordinary restart verification."""
    owner, revision = summary["position"], summary["revision"]
    keys, support, duty = context(rows, summary, level)
    seen, local, revisions = observations(rows, revision, owner, keys, support, duty, level)
    signing = reservations(rows, keys[owner], local)
    status = tally(seen)
    quorum = status["quorum_revision"]
    parent = bytes.fromhex(summary["history"][TARGET.hex()]["parent"])
    journal = sorted((int.from_bytes(k[4:], "little"), v[132:164]) for k, v in rows.items()
                     if k.startswith(b"RXGJ") and len(k) == 12)
    require(not set(revisions).intersection(rev for rev, _ in journal), "shared finality and evidence revision")
    decisions = [rev for rev, target in journal if target == TARGET]
    final = min(decisions, default=None)
    require((summary["finalized"] == TARGET.hex()) == (final is not None), "finality journal")
    require(final is None or (quorum is not None and final > quorum + 1), "early finality")
    require(summary["best"] != TARGET.hex() or (quorum is not None and revision > quorum), "early best")
    samples = dict(first_observed_selection=None, first_observed_final=None)
    # A durable endpoint alone does not date the original best-head change.
    if trace is not None:
        samples = observed(trace, parent, revisions, summary, quorum, journal)
    return dict(owner=owner, revision=revision, best=summary["best"], finalized=summary["finalized"],
                final_revision=final, signing=signing, **status, **samples)


def retained(before, after):
    """Retain the complete evidence prefix and any pending or signed intent."""
    # A stopped owner with a pending intent cannot restart the signer.
    for key, value in before.items():
        # The count row advances with the log and is checked separately.
        if key.startswith((b"NAE1", b"NAS1")):
            require(after.get(key) == value, "audit prefix changed")


def check(directory, level, before=None, trace=None):
    """Audit stopped directories only, independently of any running process."""
    prior = read_stopped(before) if before is not None else None
    return checked(read_stopped(directory), level, prior, trace)


def checked(rows, level, prior, trace):
    """Use one frozen row set for replay and cross-owner comparisons."""
    summary = inspect(rows, level, True)
    # The earlier archive may have stopped before slot three arrived.
    if prior is not None:
        old = inspect(prior, level, True)
        compare(old, summary)
        retained(prior, rows)
        # Recheck the old evidence against its own heads and revision.
        if TARGET.hex() in old["history"]:
            replay(prior, old, level)
        # No signing intent or received evidence can predate this fixture.
        else:
            require(not any(k.startswith((b"NAE1", b"NAC1", b"NAS1")) for k in prior), "premature evidence")
    # Historical panel callers supply a path. Receipt replay already authenticated the bytes.
    if trace is not None and not isinstance(trace, bytes):
        trace = trace.read_bytes()
    return replay(rows, summary, level, trace)


# One stopped owner at a time, with optional evidence from a previous stop.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=["0", "3"])
    parser.add_argument("--before", type=Path)
    parser.add_argument("--trace", type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.directory, args.level, args.before, args.trace), sort_keys=True))
