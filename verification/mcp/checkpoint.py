# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Capture one ordinary SDK checkpoint without introducing an unread peer."""

import argparse
import asyncio
import json
from pathlib import Path
import time

from client import connect
from observe import changes, confirm, lineage, snapshot


async def interval(binary, directory, old, new):
    """Bind the bounded first page to both ends of a verified path."""
    async with connect(binary, directory) as client:
        path = await lineage(client, new, old["slot"])
        assert path[-1] == old
        return {"path": path, "page": await changes(client, old, new)}


def peers(report):
    """Identify a restarted validator by its original absolute directory."""
    return {row["directory"] for row in report["observations"]}


async def capture(binary, directories, before=None, offline=None):
    """Compare local finalized headers while allowing independent best branches."""
    started = time.time()
    dirs = [d.resolve() for d in directories]
    names = set(map(str, dirs))
    assert len(names) == len(dirs)
    assert before or not offline
    assert len(dirs) == (5 if before and not offline else 6)
    # The outage must exclude one original directory and the restart restore it.
    if before:
        assert len(peers(before)) == 6 and names <= peers(before)
    # Bind the surviving set to the same pre-outage transcript.
    if offline:
        assert len(peers(offline)) == 5 and peers(offline) < names
        assert offline["intervals"]["before"]["path"][-1] == before["checkpoint"]
    heads = await asyncio.gather(*(snapshot(binary, d) for d in dirs))
    assert len({h["genesis"] for h in heads}) == 1
    checkpoint = min((h["finalized"] for h in heads), key=lambda h: h["slot"])
    records = await asyncio.gather(*(confirm(binary, d, h, checkpoint) for d, h in zip(dirs, heads)))
    assert all(r.get("transition") == records[0].get("transition") for r in records)
    intervals = {}
    # Reproduce both the full gap and the shorter catch-up interval on rejoin.
    for name, prior in (("before", before), ("offline", offline)):
        # Only the first sample lacks a predecessor.
        if prior is None:
            continue
        assert prior["genesis"] == heads[0]["genesis"]
        old = prior["checkpoint"]
        assert checkpoint["slot"] > old["slot"], "wait for a later common finalized slot"
        copies = await asyncio.gather(*(interval(binary, d, old, checkpoint) for d in dirs))
        assert all(copy == copies[0] for copy in copies)
        assert all(r["heads"]["finalized"] in copies[0]["path"] for r in prior["observations"])
        intervals[name] = copies[0]
    # The same sequence must be recoverable across the two shorter paths.
    if offline:
        joined = intervals["offline"]["path"][:-1] + offline["intervals"]["before"]["path"]
        assert joined == intervals["before"]["path"]
    return {"start": started, "finish": time.time(), "genesis": heads[0]["genesis"],
            "checkpoint": checkpoint, "observations": records, "intervals": intervals}


# The external controller decides when to stop or restart a process.
if __name__ == "__main__":
    # Observation evidence depends on the SDK assertions being active.
    if not __debug__:
        raise SystemExit("Run verification with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directories", nargs="+", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--offline", type=Path)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    task = capture(args.binary, args.directories,
                   json.loads(args.before.read_text()) if args.before else None,
                   json.loads(args.offline.read_text()) if args.offline else None)
    print(json.dumps(asyncio.run(asyncio.wait_for(task, args.timeout)), sort_keys=True))
