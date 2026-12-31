#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare the six stopped RXJ1 owners from verification/node/online.py."""

import argparse
import json
from pathlib import Path

from audit_replay import TARGET, checked, read_stopped, require, sealed


def outcome(case, result, parent):
    """Check the exact signer sets and observed head order of this public fixture."""
    clear = case in ("absent", "pending")
    participants = list(range(5 if case == "pending" else 6))
    paused = case == "pending" and result["owner"] == 5
    require(result["duties"] == participants, "duty set")
    require(result["positives"] == (participants if clear else []) and not result["negatives"], "judgment set")
    expected = {240: "pending" if paused else "complete", 145: "complete" if clear and not paused else "absent"}
    require(result["signing"] == expected, "signing state")
    head = TARGET if clear else parent
    require(result["best"] == result["finalized"] == head.hex(), "unexpected checkpoint")
    quorum = result["quorum_revision"]
    best, final = result["first_observed_selection"], result["first_observed_final"]
    require(final == result["final_revision"], "unobserved final decision")
    # The driver records the selected-only phase before committing finality.
    if clear:
        require(None not in (quorum, best, final) and quorum < best < final, "decision order")
    # Missing and mismatched input leave the assignment unresolved.
    else:
        require(quorum is best is final is None, "unexpected decision")


def panel(directory, case, level):
    """Compare signed bodies across peers while preserving local log order in replay."""
    before = read_stopped(directory / "stopped")
    common = None
    results = []
    # Only validator five restarts in this panel.
    for index in range(6):
        rows = read_stopped(directory / str(index))
        prior = before if index == 5 else None
        result = checked(rows, level, prior, directory / f"{index}.err")
        require(result["owner"] == index, "owner position")
        outcome(case, result, sealed(rows[b"H" + TARGET])[64:96])
        bodies = {sealed(v)[95:] for k, v in rows.items() if k.startswith(b"NAE1")}
        # Compare signed bytes independently of forwarding peers and arrival revisions.
        if common is None:
            common = bodies
        require(bodies == common, "different signed evidence")
        # A stopped intent remains unresolved across the whole second run.
        if index == 5 and case == "pending":
            require(rows == before, "interrupted archive changed")
        # The absent owner stopped before it could receive the release.
        if index == 5 and case == "absent":
            require(b"H" + TARGET not in before, "release already present")
        results.append(result)
    return results


# Use only the completed, stopped output of the public online driver.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--case", required=True, choices=["absent", "pending", "missing", "mismatch"])
    parser.add_argument("--level", required=True, choices=["0", "3"])
    args = parser.parse_args()
    print(json.dumps(panel(args.directory, args.case, args.level), sort_keys=True))
