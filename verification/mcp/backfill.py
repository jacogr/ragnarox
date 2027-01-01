# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bound each poll to one exact page and retain the unfinished target across sessions."""

import asyncio
import json
import time


class Walk:
    """Hold only a verified tip, frozen finalized target and next parent selector."""

    def __init__(self, genesis):
        """Begin the first walk without assuming an observed genesis response."""
        self.genesis = genesis
        self.tip = self.target = self.key = None

    def select(self, heads):
        """Pin the first page, then retry or continue at the exact immutable hash."""
        # Newer heads cannot redirect a pending walk after timeout or restart.
        if self.target is not None:
            return dict(hash=self.key, depth=16)
        # Repeated heads require no additional ancestry.
        if heads["finalized"] == self.tip:
            return None
        self.target = heads["finalized"]
        self.key = self.target["hash"]
        return dict(hash=self.key, depth=16, revision=heads["revision"])

    def advance(self, page):
        """Only release a target after the page reaches the previous tip or genesis."""
        blocks = page["blocks"]
        # Never let an unexpected reply choose the next selector.
        if not 1 <= len(blocks) <= 16 or blocks[0]["hash"] != self.key:
            raise ValueError("wrong backfill page")
        floor = self.tip["hash"] if self.tip else self.genesis
        # The crossing block must be explicitly present, even on a page boundary.
        if any(b["hash"] == floor for b in blocks):
            self.tip = self.target
            self.target = self.key = None
        # A partial page leaves the original target pending.
        elif page["more"]:
            self.key = blocks[-1]["parent"]
        # The requested chain ended without the required checkpoint.
        else:
            raise ValueError("disconnected ancestry")


async def watch_independent(binary, base, log, genesis, sample_owner, resources):
    """Use one sequential task per identity and write completed polls in end order."""
    manifest = base / "processes.json"
    finished = base / "finished"

    async def poll(i):
        """Keep a slow session from delaying another owner's next heads request."""
        walk = Walk(genesis)
        # PID updates affect only the next session, never an in-flight reply.
        while not finished.exists():
            start = time.monotonic()
            pids = json.loads(manifest.read_text())
            # Every process publication must preserve the six original positions.
            if len(pids) != 6:
                raise ValueError("PID count")
            pid = pids[i]
            # Do not let a malformed manifest select an arbitrary process group.
            if pid is not None and (type(pid) is not int or pid <= 0):
                raise ValueError("owner PID")
            usage = await asyncio.to_thread(resources, [pid])
            sample = await sample_owner(binary, base / str(i), pid, walk)
            # Ignore a session that completed after the controller ended observation.
            if finished.exists():
                return
            row = dict(owner=i, start=start, end=time.monotonic(), unix=time.time(),
                       usage=usage, samples=[sample])
            print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
            await asyncio.sleep(1)

    # A start marker gives every owner the same elapsed-time origin.
    with log.open("x") as out:
        # Permit launching before the controller creates the fixture.
        while not manifest.exists() and not finished.exists():
            await asyncio.sleep(.1)
        print(json.dumps(dict(independent=time.monotonic())), file=out, flush=True)
        async with asyncio.TaskGroup() as group:
            # One task owns each cursor for the entire run.
            for i in range(6):
                group.create_task(poll(i))
        print(json.dumps(dict(finished=time.monotonic())), file=out)
