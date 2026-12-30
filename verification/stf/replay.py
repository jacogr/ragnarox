#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify two computed chapters within otherwise supplied tiny posterior states."""

import argparse
from collections import Counter
import json
from pathlib import Path
import tempfile

import authorization
import history
import sweep
import traces
import verify


def key(index):
    """Use the Gray Paper component key, one chapter octet and thirty zeroes."""
    return bytes([index]) + bytes(30)


def substitute(post, pools, recent):
    """Compare exact bytes and replace both targets in a new mixed map."""
    mixed = post.copy()
    # Report the first divergent chapter and offset, including length differences.
    for index, result in ((1, pools), (3, recent)):
        expected = post[key(index)]
        # Never pass a supplied target through to root verification on failure.
        if expected != result:
            offset = next((i for i, (a, b) in enumerate(zip(expected, result)) if a != b),
                          min(len(expected), len(result)))
            raise ValueError(f"C({index}) discrepancy at byte {offset}, expected {len(expected)} bytes, got {len(result)}")
        mixed[key(index)] = result
    return mixed


def step(libs, path, block, prior, post, root):
    """Expose only prior state, signed block and supplied accumulation products to the transitions."""
    auth, recent, trie = libs
    queues, outputs = post[key(2)], post[key(16)]
    pools, removed = authorization.transition(auth, prior[key(1)], queues, block)
    records, evicted, nonempty, packages = history.transition(recent, prior[key(3)], block, outputs)
    mixed = substitute(post, pools, records)
    verify.rebuild(trie, path, (mixed, root), verbose=False)
    return Counter(blocks=1, pools=1, histories=1, roots=1, removals=removed,
                   queue_changes=int(prior[key(2)] != queues), evictions=int(evicted),
                   nonempty_outputs=int(nonempty), packages=packages)


def family_counts(libs, root, family, transition=step):
    """Authenticate both manifests and stream one step at a time."""
    checks, binary = traces.authenticate(root, family)
    counts = Counter()
    previous = None
    # Genesis supplies only the anchor, with no transition to replay.
    for number in range(sweep.FAMILIES[family][0] + 1):
        stem = "genesis" if number == 0 else f"{number:08}"
        path = f"traces/{family}/{stem}"
        name = path + ".json"
        data = json.loads(traces.checked(root, name, checks[name]))
        wire = path + ".bin"
        raw = traces.checked(root, wire, binary[wire])
        # Locate the signed block independently using the original raw state bytes.
        try:
            block, pre, after = traces.frame(raw, data, number == 0)
            # Retain the supplied genesis state root for the first step.
            if number == 0:
                previous = after
                continue
            # A broken chain must fail before applying the selected transition.
            if pre != previous:
                raise ValueError("state continuity mismatch")
            prior, _ = verify.snapshot(data["pre_state"])
            post, expected = verify.snapshot(data["post_state"])
            counts.update(transition(libs, path, block, prior, post, expected))
            previous = after
        # Fail at the first discrepancy with the family and step number.
        except (ValueError, KeyError) as exc:
            raise ValueError(f"{path}: {exc}") from exc
    return counts


def main():
    """Build independent libraries and require complete trace coverage."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    # Guard against a missing family or mismatched JSON revision.
    if traces.BINARY.keys() != sweep.FAMILIES.keys() or traces.examples.REVISION != verify.REVISION:
        raise ValueError("inconsistent trace manifests")
    totals = Counter()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        libs = []
        # Distinct output directories prevent the loader from reusing a different bridge.
        for name, build in (("authorization", authorization.native), ("history", history.native),
                            ("trie", verify.compile_bridge)):
            out = Path(tmp) / name
            out.mkdir()
            libs.append(build(out))
        # Keep each family independent and report completed comparisons only.
        for family in sweep.FAMILIES:
            counts = family_counts(libs, args.root, family)
            totals.update(counts)
            print(f"{family}: {dict(counts)}")
    expected = sum(n for n, _ in sweep.FAMILIES.values())
    # All numbered cases must complete both transitions and the root comparison.
    if any(totals[field] != expected for field in ("blocks", "pools", "histories", "roots")):
        raise ValueError(f"incomplete replay: {dict(totals)}")
    print(f"{verify.REVISION}: {dict(totals)}, skipped=0")


# Permit small independent checks without a full replay.
if __name__ == "__main__":
    main()
