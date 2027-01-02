#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Untimed synthetic reducer controls. No store or clock access."""

from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import tempfile

from comparison import ARMS, BUILD, MANIFEST, bind_file, require
from comparison_report import distribution, report, sweep


def reject(folder):
    """Require an incomplete or altered sample set to fail."""
    # Test the public reduction path, including the completion check.
    try:
        report(folder)
    # Missing and replaced files are both fatal.
    except (ValueError, FileNotFoundError):
        return
    raise ValueError("accepted altered run")


def fixture(folder):
    """Generate exact counts with deterministic, distinguishable synthetic samples."""
    chain = sha256()
    families = sorted(sweep.FAMILIES)
    orders = list(permutations(ARMS))
    (folder / "bridge.so").write_bytes(b"fixture")
    plan = dict(binary=sha256(b"fixture").hexdigest(), measure=True, level="3", manifest=MANIFEST,
                orders=orders, families=families)
    raw = json.dumps(plan).encode()
    bind_file(chain, "plan.json", raw)
    (folder / "plan.json").write_bytes(raw)
    # Give each round a distinct identity.
    for i, order in enumerate(orders):
        # The third adapter has exactly triple the first adapter's intervals.
        for arm in order:
            unit = ARMS.index(arm)+1
            # Keep record sizes equal for the deliberate replacement check.
            for name in families:
                sample = [[0]*2, [unit]*2, [2*unit]*2, [3*unit]*2, 0, 1, 2000, 0]
                phase = dict(start=[0]*2, ready=[unit]*2, usable=[2*unit]*2, closing=[3*unit]*2,
                             end=[4*unit]*2, written=None, rss=100)
                row = dict(store=1, witness=1, anchor=1, checkpoints=1, family=name, index=i,
                           ingest=dict(phase, samples=[sample]*sweep.FAMILIES[name][0]), ordinary=phase, full=phase)
                filename = f"{i}-{arm}-{name}.json"
                raw = json.dumps(row).encode()
                bind_file(chain, filename, raw)
                (folder / filename).write_bytes(raw)
    (folder / "complete").write_text(chain.hexdigest())


def main():
    """Check exact nearest ranks, pairing and rejection of changed files."""
    require(distribution(range(1, 102)) == dict(total=5151, maximum=101, p50=51, p95=96, p99=100), "rank")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        fixture(folder)
        rounds = report(folder)
        require(len(rounds) == 6 and all(r["ratios"]["session/sqlite"]["cpu"]["all_ack"]["p95"] == 3
                                         for r in rounds), "ratio")
        first = folder / "0-sqlite-fallback.json"
        # Equal-size substitutions must still fail the completion digest.
        for other in ("0-sqlite-preimages", "0-session-fallback", "1-sqlite-fallback"):
            first.write_bytes((folder / (other+".json")).read_bytes())
            reject(folder)
        first.unlink()
        reject(folder)


# Run only against fresh synthetic files.
if __name__ == "__main__":
    main()
