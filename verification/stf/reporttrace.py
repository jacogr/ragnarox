#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay tiny signed Reports from prior state and retained authenticated headers."""

import argparse
from collections import Counter, deque
import ctypes as c
import json
from pathlib import Path
import sys
import tempfile

import statisticstrace as stats
from statisticstrace import Span, key, traces, sweep, verify

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(verify.ROOT / "verification/crypto"))
import bander


def native(out, root, level):
    """Initialize the exact verifier instance linked into this consumer."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs",
               "-I", "rx-crypto=lib/crypto", "-I", "rx-merkle=merkle"]
    lib = verify.build_library(out, HERE / "reporttrace.xlls", imports, level=level, libraries=(bander.build(),))
    bander.initialize(lib, root, 6)
    lib.rx_trace_reports.argtypes = [c.POINTER(Span)] + [c.c_void_p] * 5 + [c.c_uint64, c.POINTER(c.c_uint64)]
    lib.rx_trace_reports.restype = c.c_uint64
    return lib


def accounts(prior):
    """Extract the actual interleaved C(255,s) keys and prior account bytes."""
    rows = []
    # Exclude every other state key before decoding the service id.
    for raw, value in prior.items():
        # A service account has zeroes in all remaining positions.
        if raw[0] == 255 and not any(raw[2:8:2]) and not any(raw[8:]):
            rows.append((int.from_bytes(raw[1:8:2], "little"), value))
    return b"".join(service.to_bytes(4, "little") + value for service, value in sorted(rows))


def chapters(raw):
    """Split exactly five computed Safrole chapters without using target sizes."""
    fields = {}
    # Reject truncation and empty fields before performing comparisons.
    for chapter in (4, 6, 8, 9, 11):
        n = int.from_bytes(raw[:4], "little")
        # Every tiny chapter includes at least a count or fixed value.
        if not 0 < n <= len(raw) - 4:
            raise ValueError(f"invalid computed C({chapter})")
        fields[chapter], raw = raw[4:4+n], raw[4+n:]
    # Reject unexpected extra transition output.
    if raw:
        raise ValueError("trailing Safrole bytes")
    return fields


def transition(lib, block, prior, ceiling, headers):
    """Authenticate and admit the complete block before reading any target."""
    retained = b"".join(len(h).to_bytes(4, "little") + h for h in reversed(headers))
    values = (block, *(prior[key(i)] for i in (13, 10, 11, 8, 4, 6, 5, 9, 7)),
              ceiling.to_bytes(4, "little"), *(prior[key(i)] for i in (1, 3, 14, 15)),
              accounts(prior), retained)
    src = (Span * 17)(*(Span(v, len(v)) for v in values))
    cap = 1 << 20
    out, tmp, sets, rows, safrole = (c.create_string_buffer(cap) for _ in range(5))
    words = (c.c_uint64 * 18)()
    size = lib.rx_trace_reports(src, out, tmp, sets, rows, safrole, cap, words)
    mask, nsets, nrows, nsafrole, tickets, credentials, fallback = words[11:]
    # Keep every chapter unusable on failure, including earlier partial writes.
    if not all(0 < n <= cap for n in (size, nsets, nrows, nsafrole)):
        raise ValueError("combined signed admission failed")
    fields = chapters(safrole[:nsafrole])
    fields.update({5: sets[:nsets], 10: rows[:nrows]})
    names = ("archived_signers", "reporter_keys", "available", "submissions", "epochs",
             "assurance_signatures", "verdicts", "judgment_signatures", "culprit_signatures",
             "fault_signatures", "incoming_guarantees")
    counts = Counter(dict(zip(names, words[:11])))
    counts.update(ticket_proofs=tickets, guarantee_signatures=credentials, seal_proofs=1, entropy_proofs=1,
                  fallback_seals=fallback, ticket_seals=1 - fallback)
    return fields, out[:size], mask, counts


def evidence(block, records, counts):
    """Independently match original lookup commitments and count rotation use."""
    slot = block["header"]["slot"]
    guarantees = block["extrinsic"]["guarantees"]
    signatures = sum(len(g["signatures"]) for g in guarantees)
    # Confirm the occurrence counts against signed fixture inputs.
    if len(guarantees) != counts["incoming_guarantees"] or signatures != counts["guarantee_signatures"]:
        raise ValueError("guarantee count mismatch")
    # Keep proof coverage independent of the number of blocks with tickets.
    if len(block["extrinsic"]["tickets"]) != counts["ticket_proofs"]:
        raise ValueError("ticket count mismatch")
    # Each record carries the digest of original bytes and the next prior root.
    links = {(h, t, s): genesis for h, t, s, genesis in records}
    # All ancient and immediate-parent lookups require explicit evidence.
    for guarantee in guarantees:
        ctx = guarantee["report"]["context"]
        anchor = (verify.octets(ctx["lookup_anchor"], 32), ctx["lookup_anchor_slot"],
                  verify.octets(ctx["lookup_anchor_state_root"], 32))
        # Neither the post-state nor a supplied history can replace a missing edge.
        if anchor not in links or not 0 < slot - anchor[1] <= 24:
            raise ValueError("lookup edge mismatch")
        counts.update(lookup_edges=1, genesis_lookups=int(links[anchor]),
                      parent_lookups=int(anchor[0] == records[-1][0]),
                      prior_rotations=int(guarantee["slot"] // 4 != slot // 4),
                      prior_epochs=int(guarantee["slot"] // 12 != slot // 12))


def compare(libs, path, block, prior, data, headers, records):
    """Check independent projections before opening the expected chapters."""
    linked, oracle, trie, _ = libs
    header = data["block"]["header"]
    fields, activity, mask, counts = transition(linked, block, prior, header["slot"], headers)
    evidence(data["block"], records, counts)
    independent = stats.transition(oracle, block, prior, fields[8], fields[9])
    # The legacy overlay is an independent regression check after admission.
    if independent[:4] != (activity, fields[5], fields[10], mask):
        raise ValueError("independent assignment or statistics projection mismatch")
    # The occurrence count may exceed the number of distinct reporter keys.
    if independent[4]["signers"] != counts["guarantee_signatures"]:
        raise ValueError("independent credential count mismatch")
    post, root = verify.snapshot(data["post_state"])
    mixed = post.copy()
    # Check every independently computed chapter before replacing any target.
    for index, value in fields.items():
        # No missing or extra bytes are allowed in the encoded state.
        if post[key(index)] != value:
            raise ValueError(f"C({index}) mismatch")
        mixed[key(index)] = value
    mixed[key(13)], coverage = stats.compare(activity, post[key(13)], mask)
    verify.rebuild(trie, path, (mixed, root), verbose=False)
    counts.update(coverage)
    counts.update(blocks=1, mixed_roots=1, epoch_marks=int(header["epoch_mark"] is not None),
                  winning_marks=int(header["tickets_mark"] is not None))
    return counts


def family_counts(libs, root, family):
    """Keep distinct authenticated chains and reset both archives at genesis."""
    codec = libs[3]
    checks, binary = traces.authenticate(root, family)
    headers, records = deque(maxlen=24), deque(maxlen=24)
    counts = Counter()
    parent = previous = None
    # Visit every numbered step after its own genesis.
    for number in range(sweep.FAMILIES[family][0] + 1):
        stem = f"{number:08}" if number else "genesis"
        path = f"traces/{family}/{stem}"
        data = json.loads(traces.checked(root, path + ".json", checks[path + ".json"]))
        raw = traces.checked(root, path + ".bin", binary[path + ".bin"])
        block, pre, post = traces.frame(raw, data, number == 0)
        header = data["block"]["header"] if number else data["header"]
        digest = traces.signed_hash(codec, block, header)
        size = codec.rx_header(block, len(block), c.create_string_buffer(32))
        # Bind the archive ceiling to the actual signed header field.
        if header["slot"] != int.from_bytes(block[96:100], "little"):
            raise ValueError(f"{path}: slot mismatch")
        # Genesis contributes its signed header and initial state only.
        if number:
            # Check all adjacent chain edges independently of Reports lookups.
            if pre != previous or block[:64] != parent + pre:
                raise ValueError(f"{path}: broken parent or state link")
            prior, _ = verify.snapshot(data["pre_state"])
            records.append((parent, int.from_bytes(headers[-1][96:100], "little"), block[32:64], number == 1))
            # Attach the first divergent block without skipping any family.
            try:
                counts.update(compare(libs, path, block, prior, data, headers, records))
            # Preserve the underlying discrepancy for diagnosis.
            except (ValueError, KeyError) as exc:
                raise ValueError(f"{path}: {exc}") from exc
        headers.append(block[:size])
        parent, previous = digest, post
    return counts


def main():
    """Require the full pinned signed corpus and every mixed root."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    level = "-O" + args.level
    totals = Counter()
    # Keep the JSON and binary manifests at the same revision.
    if traces.BINARY.keys() != sweep.FAMILIES.keys() or traces.examples.REVISION != verify.REVISION:
        raise ValueError("trace manifest drift")
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        dirs = [Path(tmp) / name for name in ("linked", "oracle", "trie", "codec")]
        # Prevent loaded libraries from sharing an output path.
        for directory in dirs:
            directory.mkdir()
        libs = (native(dirs[0], args.root, level), stats.native(dirs[1], level=level),
                verify.compile_bridge(dirs[2]), traces.examples.compile_bridge(dirs[3]))
        # Print coverage per family and aggregate only complete results.
        for family in sweep.FAMILIES:
            counts = family_counts(libs, args.root, family)
            totals.update(counts)
            print(f"{family}: {dict(counts)}", flush=True)
    expected = sum(n for n, _ in sweep.FAMILIES.values())
    # No proof or mixed-root failure may silently reduce coverage.
    if any(totals[k] != expected for k in ("blocks", "mixed_roots", "seal_proofs", "entropy_proofs")):
        raise ValueError("incomplete signed replay")
    print(f"{verify.REVISION}: {dict(totals)}, skipped=0")


# Permit focused checks without running a full replay.
if __name__ == "__main__":
    main()
