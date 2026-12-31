# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Observe five or six running nodes without scheduling any validator work."""

import argparse
import asyncio
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import os
import select
import subprocess
import time

from client import connect, query


@contextmanager
def stalled(binary, directory):
    """Stop reading the native stdio command after a verified handshake."""
    command = [binary.resolve(), "mcp", directory.resolve()]
    with subprocess.Popen(command, env={"PATH": ""}, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        # Complete initialization before leaving discovery replies unread.
        try:
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "stalled", "version": "1"}}}
            notice = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            proc.stdin.write((json.dumps(init) + "\n").encode())
            proc.stdin.flush()
            assert select.select([proc.stdout], [], [], 4)[0]
            assert json.loads(proc.stdout.readline())["result"]["protocolVersion"] == "2025-11-25"
            proc.stdin.write((json.dumps(notice) + "\n").encode())
            proc.stdin.flush()
            fd = proc.stdin.fileno()
            os.set_blocking(fd, False)
            sent = 0
            # Bound the burst independently of the size of the input pipe.
            for request_id in range(2, 4098):
                frame = {"jsonrpc": "2.0", "id": request_id, "method": "tools/list"}
                # Submit a complete frame without waiting on the relay.
                try:
                    line = (json.dumps(frame) + "\n").encode()
                    # A short pipe write must not become a malformed next request.
                    if os.write(fd, line) != len(line):
                        break
                    sent += 1
                # A full input pipe ends the burst without counting another request.
                except BlockingIOError:
                    break
            assert sent > 0 and select.select([proc.stdout], [], [], 4)[0]
            yield sent
            assert proc.poll() is None
        # Ensure a failed handshake also releases the subprocess.
        finally:
            # Disconnect the stalled observer without draining queued replies.
            if proc.poll() is None:
                proc.kill()


async def lineage(client, target, floor):
    """Inspect at most 256 blocks, stopping at or below the requested slot."""
    identity = target["hash"]
    chain = []
    # Every page has an explicit hash so moving heads cannot redirect the walk.
    for _ in range(16):
        page = await query(client, "ancestry", {"hash": identity, "depth": 16})
        assert 1 <= len(page["blocks"]) <= 16
        # Verify the exact starting identity and all adjacent edges.
        for block in page["blocks"]:
            assert block["hash"] == identity
            # Reject non-descending edges across page boundaries too.
            if chain:
                assert block["slot"] < chain[-1]["slot"]
            # Bind the first complete header to the supplied target.
            else:
                assert block == target
            chain.append(block)
            # Return the crossing header so callers can verify its exact identity.
            if block["slot"] <= floor:
                return chain
            identity = block["parent"]
        assert page["more"], "ancestry ended before the requested checkpoint"
    raise AssertionError("checkpoint exceeds the 256-block observation budget")


async def changes(client, before, after):
    """Verify one bounded diff by reading a changed key from both maps."""
    args = {"from": before["hash"], "to": after["hash"], "lo": "00" * 31, "hi": "ff" * 31}
    page = await query(client, "changes", args)
    assert page["from"] == before and page["to"] == after
    assert len(page["changes"]) <= 8 and page["scanned"] <= 32
    # Compare one returned change with independently selected exact snapshots.
    if page["changes"]:
        change = page["changes"][0]
        # Validate each side against its own block, including absent values.
        for name, target in (("before", before), ("after", after)):
            point = await query(client, "state", {"hash": target["hash"], "key": change["key"]})
            assert point["target"] == target and point["evidence"] == "full"
            assert point["value"] == change[name]
    rows = json.dumps(page["changes"], sort_keys=True, separators=(",", ":")).encode()
    return {"arguments": args, "count": len(page["changes"]), "scanned": page["scanned"],
            "next": page.get("next"), "rowsSha256": hashlib.sha256(rows).hexdigest()}


async def snapshot(binary, directory):
    """Obtain one coherent local observation via a fresh stdio invocation."""
    async with connect(binary, directory) as client:
        return await query(client, "heads", {})


async def confirm(binary, directory, heads, checkpoint, sibling=None):
    """Confirm finality by descent and separately inspect an optional fork."""
    async with connect(binary, directory) as client:
        path = await lineage(client, heads["finalized"], checkpoint["slot"])
        assert path[-1] == checkpoint, "conflicting finalized checkpoint"
        block = await query(client, "block", {"hash": checkpoint["hash"]})
        assert block["blocks"] == [checkpoint]
        assert block["genesis"] == heads["genesis"]
        best = await lineage(client, heads["best"], heads["finalized"]["slot"])
        assert best[-1] == heads["finalized"]
        result = {"directory": str(directory), "heads": heads, "checkpointDepth": len(path) - 1}
        # A non-genesis checkpoint has a reproducible parent transition.
        if checkpoint["hash"] != heads["genesis"]:
            parent = await query(client, "block", {"hash": checkpoint["parent"]})
            result["transition"] = await changes(client, parent["blocks"][0], checkpoint)
        # Fork evidence requires different hashes with a common direct parent.
        if sibling:
            a, b = [await query(client, "block", {"hash": h}) for h in sibling]
            left, right = a["blocks"][0], b["blocks"][0]
            assert left["hash"] != right["hash"] and left["parent"] == right["parent"]
            result["fork"] = await changes(client, left, right)
        return result


async def advance(binary, directory):
    """Measure one observed finality advance and replay the old revision."""
    baseline = await snapshot(binary, directory)
    start = time.monotonic()
    # The outer observation timeout bounds attempts, including a halted node.
    while True:
        await asyncio.sleep(0.25)
        advanced = await snapshot(binary, directory)
        assert advanced["genesis"] == baseline["genesis"]
        assert advanced["finalized"]["slot"] >= baseline["finalized"]["slot"]
        # Re-read by exact identity when the finalized anchor advances.
        if advanced["finalized"]["slot"] > baseline["finalized"]["slot"]:
            break
    elapsed = time.monotonic() - start
    async with connect(binary, directory) as client:
        await query(client, "heads", {"revision": baseline["revision"]}, "stale")
        old, new = baseline["finalized"], advanced["finalized"]
        segment = await lineage(client, new, old["slot"])
        assert segment[-1] == old
        delta = await changes(client, old, new)
    return {"before": old, "after": new, "observedSeconds": elapsed,
            "oldRevision": baseline["revision"], "newRevision": advanced["revision"],
            "changes": delta}


async def replay(binary, directory, checkpoint, previous):
    """Reproduce the same interval on every surviving or restarted process."""
    async with connect(binary, directory) as client:
        segment = await lineage(client, checkpoint, previous["slot"])
        assert segment[-1] == previous
        return await changes(client, previous, checkpoint)


async def retained(binary, directory, genesis, target):
    """Check one independently supplied archive identity without claiming finality."""
    async with connect(binary, directory) as client:
        page = await query(client, "ancestry", {"hash": target, "depth": 2})
        assert page["genesis"] == genesis and page["blocks"][0]["hash"] == target
        child, parent = page["blocks"]
        assert child["parent"] == parent["hash"] and child["slot"] > parent["slot"]
        return {"block": child, "parent": parent, "changes": await changes(client, parent, child)}


async def observe(binary, directories, progress=False, sibling=None, previous=None, target=None):
    """Compare finalized identities before, during and after a stalled reader."""
    assert len(directories) in (5, 6)
    assert len({d.resolve() for d in directories}) == len(directories)
    initial = await asyncio.gather(*(snapshot(binary, d) for d in directories))
    assert len({h["genesis"] for h in initial}) == 1
    timing = {}
    # Record one independent control interval before adding a slow observer.
    if progress:
        timing["control"] = await advance(binary, directories[0])
    with stalled(binary, directories[0]) as queued:
        # Require the same node to advance while stdout goes unread.
        if progress:
            timing["stalled"] = await advance(binary, directories[0])
        current = await asyncio.gather(*(snapshot(binary, d) for d in directories))
    # Reconnect after the stalled reader disconnects and confirm exact ancestry.
    checkpoint = min((h["finalized"] for h in current), key=lambda h: h["slot"])
    records = await asyncio.gather(*(confirm(binary, d, h, checkpoint, sibling if i == 0 else None)
                                     for i, (d, h) in enumerate(zip(directories, current))))
    assert len({json.dumps(r.get("transition"), sort_keys=True) for r in records}) == 1
    result = {"checkpoint": checkpoint, "initial": initial, "stalledRequests": queued,
              "finality": timing, "observations": records}
    # A stored sibling or signed archive item may be outside the chosen branch.
    if target:
        copies = await asyncio.gather(*(retained(binary, d, current[0]["genesis"], target)
                                        for d in directories))
        assert all(copy == copies[0] for copy in copies)
        result["retained"] = copies[0]
    # A previous transcript binds the outage and rejoin observations together.
    if previous:
        assert previous["initial"][0]["genesis"] == current[0]["genesis"]
        old = previous["checkpoint"]
        assert checkpoint["slot"] > old["slot"]
        deltas = await asyncio.gather(*(replay(binary, d, checkpoint, old) for d in directories))
        assert all(delta == deltas[0] for delta in deltas)
        result["previous"] = old
        result["interval"] = deltas[0]
    return result


# Keep the six-process controller independent of the verification client.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directories", type=Path, nargs="+")
    parser.add_argument("--progress", action="store_true")
    parser.add_argument("--siblings", nargs=2)
    parser.add_argument("--target", help="retained non-genesis header hash on every node")
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--timeout", type=float, default=45)
    args = parser.parse_args()
    prior = json.loads(args.previous.read_text()) if args.previous else None
    task = observe(args.binary, args.directories, args.progress, args.siblings, prior, args.target)
    print(json.dumps(asyncio.run(asyncio.wait_for(task, args.timeout)), sort_keys=True))
