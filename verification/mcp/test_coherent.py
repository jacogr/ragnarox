# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Deterministic SDK doubles and local files only. No nodes or helper processes."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mcp.types import CallToolResult, TextContent

from coherent import account, advance, audit, reconcile, watch
from milestone import OWNERS, block
from roster import EVENTS, Publisher, Timeline, decode, encode, lines
from segment import capture, replay
from test_milestone import answer, fixture


def result(data, error=False):
    """Match the SDK's text and structured representations."""
    return CallToolResult(content=[TextContent(type="text", text=encode(data))],
                          structuredContent=data, isError=error)


class Model:
    """Serve a 207-header path in thirteen pages plus a locator."""

    def __init__(self):
        """Start at a deep tip so repeat and restart depths differ."""
        self.node, self.keys = fixture(207)
        self.ranks = {k: i for i, k in enumerate(self.keys)}
        self.height = 206
        self.fault = None

    @asynccontextmanager
    async def session(self, pin):
        """Inject late cleanup separately from an interrupted tool."""
        yield self
        # Simulate losing the session after the last proof page returned.
        if self.fault == "cleanup":
            raise TimeoutError()

    async def call_tool(self, name, args):
        """Return the requested path even on a changed first-page final."""
        h = self.height
        # The locator always describes the initial revision.
        if name == "chain_heads":
            return result(answer(self.node, self.keys[h], h+1))
        # Advance eligibility metadata without changing the selected final.
        if self.fault == "metadata":
            h += 1
            heads = answer(self.node, self.keys[h-1], h+1)
            heads["eligible"] = False
        # Keep ordinary pages at the locator revision.
        else:
            heads = answer(self.node, self.keys[h], h+1)
        # Interrupt the first proof request after a successful locator.
        if self.fault == "timeout":
            raise TimeoutError()
        # Reject only the pinned continuation so the first page survives.
        if self.fault == "stale" and "revision" in args:
            return result(dict(error="stale"), True)
        # Return the old path with a newly finalized head.
        if self.fault == "moved":
            heads = answer(self.node, self.keys[h+1], h+2)
        i = self.ranks[args["hash"]]
        values = [block(self.node, k) for k in self.keys[i::-1][:args["depth"]]]
        return result(dict(heads, blocks=values, more=i+1 > len(values)))


class Sessions(unittest.IsolatedAsyncioTestCase):
    """Compare live decisions with replay from the serialized attempts."""

    def setUp(self):
        """Provide independent stopped evidence for every test."""
        self.model = Model()
        self.key = [0, 1, 123, "run", 2, 1]

    def read(self, sample):
        """Replay a single session outside any roster race."""
        return replay(sample, self.key, None, None, self.model.node, self.model.ranks, 0, sample["exit"])[0]

    async def test_complete(self):
        """The observation is the first page, while the proof ends on the thirteenth."""
        sample, live = await capture(self.model.session, self.key, None)
        walk = self.read(decode(encode(sample)))
        calls = sample["calls"]
        self.assertEqual(len(calls), 14)
        self.assertEqual(sum(len(c["reply"]["blocks"]) for c in calls[1:]), 207)
        self.assertEqual(walk.window, (calls[1]["start"], calls[1]["end"]))
        self.assertEqual(live.joined, calls[-1]["end"])
        self.assertEqual(walk.joined, live.joined)
        self.assertNotIn("revision", calls[1]["args"])
        self.assertEqual(calls[2]["args"]["revision"], "207")
        sample["exit"] = sample["deadline"]
        self.assertEqual(advance({}, sample, self.read(sample), True), "late")

    async def test_metadata(self):
        """The first page can advance local metadata without moving finality."""
        self.model.fault = "metadata"
        self.model.node["journal"][1][-1] = self.model.keys[206]
        sample, _ = await capture(self.model.session, self.key, None)
        walk = self.read(sample)
        self.assertFalse(walk.observed["eligible"])
        self.assertTrue(walk.locator["eligible"])
        self.assertEqual(walk.observed["revision"], "208")
        self.assertEqual(sample["calls"][2]["args"]["revision"], "208")

    async def test_cancel(self):
        """Trigger an actual asyncio deadline at a controlled suspension point."""
        async def suspend(name, args):
            """Yield until the session timer cancels the outstanding locator."""
            await asyncio.Future()

        self.model.call_tool = suspend
        with patch("segment.SECONDS", .02):
            sample, _ = await capture(self.model.session, self.key, None)
            self.assertEqual(sample["calls"][0]["failure"], "timeout")
            self.assertEqual(advance({}, sample, self.read(sample), True), "late")

    async def test_gaps(self):
        """No error may carry a cursor into the next poll."""
        # Exercise each way a plausible proof can lose credit.
        for fault in ("timeout", "cleanup", "stale", "moved"):
            self.model.fault = fault
            sample, live = await capture(self.model.session, self.key, None)
            expected = "timeout" if fault == "cleanup" else fault
            # Capture and replay must agree on checkpoint admission.
            for walk in (live, self.read(sample)):
                confirmed = {}
                self.assertEqual(advance(confirmed, sample, walk, True), expected)
                self.assertFalse(confirmed)
            # The journal must distinguish interruption from a returned error.
            if fault == "timeout":
                self.assertEqual(sample["calls"][-1]["failure"], "timeout")

    async def test_tampering(self):
        """Individually invalidate selectors, representations, progress and proofs."""
        original, _ = await capture(self.model.session, self.key, None)
        # Isolate each mutation from the other rejection paths.
        for field in ("revision", "eligible", "parent", "slot", "more", "posteriorRoot",
                      "selector", "missing", "extra", "text", "deadline", "interval"):
            sample = deepcopy(original)
            calls = sample["calls"]
            call = calls[2]
            reply = call["reply"]
            # Break page metadata while retaining valid headers.
            if field in ("revision", "eligible", "more"):
                reply[field] = {"revision": "208", "eligible": False, "more": False}[field]
            # Alter an interior commitment while preserving page length.
            elif field in ("parent", "slot", "posteriorRoot"):
                reply["blocks"][0][field] = reply["blocks"][1][field] if field != "posteriorRoot" else "ef"*32
            # A boolean cannot substitute for an integer request depth.
            elif field == "selector":
                call["args"]["depth"] = True
            # Remove the page that would have reached genesis.
            elif field == "missing":
                calls.pop()
            # Append another request after proof completion.
            elif field == "extra":
                calls.append(calls[-1])
            # A recorded session cannot grant itself extra time.
            elif field == "deadline":
                sample["deadline"] += 1
            # Make the continuation overlap an earlier call.
            elif field == "interval":
                call["start"] = sample["entry"]
            call["text"] = "{}" if field == "text" else encode(reply)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.read(sample)


class Counters(unittest.TestCase):
    """Check exclusion of unstable readings and PID-local CPU deltas."""

    def test_usage(self):
        """A new process starts its own CPU series."""
        counters, stats = {}, [dict(sampledCPUSeconds=0, peakResidentKiB=0)]
        # Cross a roster boundary and restart the CPU counter on a new PID.
        for pid, cpu, stable in ((10, 4, True), (10, 6, True), (10, 8, False), (99, 1, True)):
            account({str(pid): dict(cpu=cpu, rss=100*cpu)}, [[1, pid]], stable, counters, stats)
        self.assertEqual(stats[0], dict(sampledCPUSeconds=2, peakResidentKiB=600))
        with self.assertRaises(ValueError):
            account({"99": dict(cpu=0, rss=5)}, [[2, 99]], True, counters, stats)


class Panel(unittest.IsolatedAsyncioTestCase):
    """Exercise all six pins and an in-flight replacement using a synthetic controller."""

    def start(self, pin, pid):
        """Publish only after readiness."""
        self.publisher.mark("spawn", pin, pid)
        self.publisher.mark("ready", pin, pid)

    def stop(self, pin, pid):
        """Orderly withdrawal must precede termination and closure."""
        # Preserve the complete teardown order for every synthetic owner.
        for event, status in (("withdraw", None), ("signal", 15), ("reap", 0), ("closed", True)):
            self.publisher.mark(event, pin, pid, status)

    @asynccontextmanager
    async def connect(self, binary, directory):
        """Change one assignment during the second round without losing its replies."""
        # Invalidate the whole gather by replacing only one owner.
        if self.number == 2 and directory.name == "0":
            self.stop(0, 10)
            self.start(0, 99)
        yield self.model

    async def tick(self, delay):
        """Advance one round per mocked sleep, without wall-clock waits."""
        self.number += 1
        # Advance once so the discarded round could otherwise move the cursor.
        if self.number == 2:
            self.model.height += 1
        # Finish after observing the new generation and its first repeat.
        if self.number == 5:
            # Close the replacement and every surviving original PID.
            for i in OWNERS:
                self.stop(i, 10+i if i else 99)
            self.publisher.mark("finish")

    async def asyncSetUp(self):
        """Write and reread the same public files as the command line."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.log = self.base / "rounds"
        self.model = Model()
        self.nodes = [self.model.node] * 6
        self.publisher = Publisher(self.base)
        self.number = 1
        # Establish a complete ready roster before the first gather.
        for pin in OWNERS:
            self.start(pin, pin+10)
        with patch("coherent.connect", self.connect), patch("coherent.resources", return_value={}), \
                patch("coherent.asyncio.sleep", self.tick):
            await watch(None, self.base, self.log)
        with self.log.open() as stream:
            self.rows = list(lines(stream))
        with (self.base / EVENTS).open() as stream:
            self.events = list(lines(stream))

    async def test_panel(self):
        """A swapped generation must prove the whole path before using depth one."""
        with patch("coherent.stopped_nodes", return_value=(self.nodes, {}, False)):
            report = audit(self.base, self.log, False, 1)
            with self.assertRaises(ValueError):
                audit(self.base, self.log, False, 2)
        self.assertEqual((report["unanimous"], report["boundary"], report["descendants"]), (3, 1, 1))
        self.assertEqual(report["skippedSlots"], 1)
        self.assertEqual(len(report["readyToFirstJoinSeconds"]), 7)
        third = self.rows[2]["samples"]
        self.assertEqual(len(third[0]["calls"]), 14)
        self.assertEqual(third[1]["calls"][1]["args"]["depth"], 16)
        # Every pin must still prove its unchanged tip on the next poll.
        for sample in self.rows[3]["samples"]:
            self.assertEqual(sample["calls"][1]["args"]["depth"], 1)

    async def test_invalid_lifetimes(self):
        """Reject missing, stale, reused and failed controller evidence."""
        # Mutate one lifecycle fact per independent replay.
        for change in ("missing", "recycled", "status", "sequence", "generation", "clock", "finish"):
            events = deepcopy(self.events)
            # Remove a required transition before the next spawn.
            if change == "missing":
                events.pop(3)
            # Reuse a PID from a closed generation.
            elif change == "recycled":
                next(e for e in events if e["pid"] == 99)["pid"] = 10
            # A failed closure cannot release the final pin.
            elif change == "status":
                events[-2]["status"] = False
            # Skip one publication sequence number.
            elif change == "sequence":
                events[1]["snapshot"]["seq"] += 1
            # Reject a boolean even when it compares equal to generation one.
            elif change == "generation":
                events[2]["generation"] = True
            # Reverse a publication bracket.
            elif change == "clock":
                events[2]["after"] = 0
            # Drop the controller finish marker.
            else:
                events.pop()
            with self.subTest(change=change), self.assertRaises(ValueError):
                Timeline(events)

    async def test_invalid_rounds(self):
        """Check boundary replies too, even though no cursor advances there."""
        timeline = Timeline(self.events)
        # Corrupt each binding independently of the underlying archive.
        for change in ("stale", "identity", "metadata", "truncated", "missing"):
            rows = deepcopy(self.rows)
            # Substitute a genuine snapshot from before the replacement.
            if change == "stale":
                rows[2]["before"] = rows[1]["before"]
            # Assign the new session to its predecessor.
            elif change == "identity":
                rows[2]["samples"][0]["identity"][1] = 1
            # Discarded rounds must still obey same-revision consistency.
            elif change == "metadata":
                call = rows[1]["samples"][0]["calls"][0]
                call["reply"]["eligible"] = False
                call["text"] = encode(call["reply"])
            # Remove the final watcher record.
            elif change == "truncated":
                rows.pop()
            # A repeated tip still requires its depth-one page.
            else:
                rows[3]["samples"][0]["calls"].pop()
            with self.subTest(change=change), self.assertRaises(ValueError):
                reconcile(self.nodes, rows, timeline)


# Keep these offline checks independently runnable.
if __name__ == "__main__":
    unittest.main()
