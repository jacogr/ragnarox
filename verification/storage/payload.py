#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure logical state and signed block bytes in the pinned Tiny traces."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "codec"))
import traces
from traces import natural, sweep, verify


def changes(before, after, root):
    """Produce a deterministic payload and check it reconstructs the map."""
    puts = sorted(after.items() - before.items())
    deletes = sorted(before.keys() - after.keys())
    replay = before.copy()
    data = bytearray(root + natural(len(puts)))
    # Include the complete replacement value even for a one-byte edit.
    for key, value in puts:
        replay[key] = value
        data.extend(key + natural(len(value)) + value)
    data.extend(natural(len(deletes)))
    # Deletions carry only keys and must remove existing rows.
    for key in deletes:
        del replay[key]
        data.extend(key)
    # Detect omitted or misclassified changes before counting the step.
    if replay != after:
        raise ValueError("change set did not reproduce posterior state")
    return bytes(data), Counter(puts=len(puts), deletes=len(deletes), delta=len(data))


def transitions(directory, family):
    """Check both manifests and chain the maps and roots through genesis."""
    checks, binaries = traces.authenticate(directory, family)

    def read(name):
        """Recheck both step files against the authenticated manifests."""
        path = f"traces/{family}/{name}"
        return traces.checked(directory, path + ".bin", binaries[path + ".bin"]), json.loads(
            traces.checked(directory, path + ".json", checks[path + ".json"])
        )

    raw, genesis = read("genesis")
    traces.frame(raw, genesis, True)
    previous = verify.snapshot(genesis["state"])
    # Seed continuity with genesis but exclude its bytes from the totals.
    for step in range(1, sweep.FAMILIES[family][0] + 1):
        raw, source = read(f"{step:08}")
        block, prior, root = traces.frame(raw, source, False)
        # Check both map continuity and the signed header's prior root.
        if verify.snapshot(source["pre_state"]) != previous or block[32:64] != prior:
            raise ValueError(f"{family}/{step}: discontinuous state")
        after = verify.snapshot(source["post_state"])
        full = len(raw) - len(block) - len(traces.raw_state(source["pre_state"]))
        delta, counts = changes(previous[0], after[0], root)
        counts.update(steps=1, full=full, blocks=len(block))
        yield raw[-full:], delta, counts
        previous = after


def measure(directory, family):
    """Sum the same payloads used for checkpoint measurements."""
    totals = Counter()
    # Do not retain complete states across steps.
    for _, _, counts in transitions(directory, family):
        totals.update(counts)
    return totals


# Run the offline corpus only when invoked directly.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    total = Counter()
    # Report each authenticated family separately before aggregating.
    for family in sweep.FAMILIES:
        result = measure(args.directory, family)
        print(family, dict(result), flush=True)
        total.update(result)
    print("total", dict(total))
