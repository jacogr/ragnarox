# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Synthetic transcript checks for the opt-in six-owner observer."""

from contextlib import asynccontextmanager
import copy
import unittest
from unittest.mock import patch

from anyio import BrokenResourceError, EndOfStream
from mcp.shared.exceptions import McpError
from mcp.types import CONNECTION_CLOSED, ErrorData

from milestone import PIN, Gap, block, capture, reconcile, remember_catalog, sample_owner


# Distances count edges. The page must also include the old checkpoint.
BOUNDARIES = ((15, 1), (16, 2), (17, 2), (999, 63), (1000, 63), (1001, 63))


def fixture(count):
    """Build a chain with one skipped slot per edge and one abandoned sibling."""
    keys = [PIN] + [f"{i:064x}" for i in range(1, count + 1)]
    history = {key: dict(slot=2*i, parent=keys[i-1] if i else None, root="ab"*32)
               for i, key in enumerate(keys)}
    history["ff"*32] = dict(slot=1, parent=PIN, root="cd"*32)
    return dict(history=history, catalogs={}, revision=count + 2, finalized=keys[-1],
                journal=(list(range(1, count+2)), keys)), keys


def answer(node, key, revision):
    """Expose a selected header as both heads at a chosen local revision."""
    return dict(source="local", genesis=PIN, revision=str(revision), eligible=True,
                best=block(node, key), finalized=block(node, key))


def row(t, sample):
    """Give each owner a separately mutable copy of a successful round."""
    return dict(start=t, end=t+.5, usage={}, samples=[dict(copy.deepcopy(sample), pid=i+1) for i in range(6)])


def example():
    """Return a complete three-round transcript with two finalized advances."""
    node, keys = fixture(2)
    rows = []
    # Each revision advances exactly one edge in this short run.
    for i, key in enumerate(keys):
        heads = answer(node, key, i+1)
        page = dict(heads, blocks=[block(node, k) for k in keys[i::-1]], more=False)
        rows.append(row(i, dict(heads=heads, pages=[page])))
    return [copy.deepcopy(node) for _ in range(6)], rows + [dict(finished=3)]


class Resources(unittest.TestCase):
    """Check process evidence without changing the raw SDK transcript."""

    def setUp(self):
        """Use two synchronized rounds and a third during shutdown."""
        self.nodes, self.rows = example()
        self.bounds = {"first": (tuple(range(1, 7)), 0, 2, 3)}
        # Make all initial CPU samples zero with positive RSS.
        for t, item in enumerate(self.rows[:-1]):
            item["usage"] = {str(i): dict(cpu=t, rss=100 + t) for i in range(1, 7)}

    def test_terminal_zero(self):
        """Retain a last good counter and separate shutdown from interval CPU."""
        self.rows[2]["usage"]["6"] = dict(cpu=0, rss=0)
        original = copy.deepcopy(self.rows)
        report = reconcile(self.nodes, self.rows, self.bounds)
        self.assertEqual(self.rows, original)
        last = report["owners"][5]
        self.assertEqual(last["cpu"], {"6": 1})
        self.assertEqual(last["rssKiB"], 101)
        self.assertEqual(last["resourceSamples"]["invalid"], 1)
        self.assertEqual(report["resources"]["windows"]["first"],
                         dict(samples=2, excluded=1, sampledCpuSeconds=11, cpuSeconds=6,
                              start=0, end=1, seconds=1))

    def test_missing_and_invalid(self):
        """Never invent a total from an incomplete cohort."""
        del self.rows[0]["usage"]["1"]
        self.rows[1]["usage"]["1"]["cpu"] = -1
        self.rows[2]["usage"]["1"]["cpu"] = float("nan")
        report = reconcile(self.nodes, self.rows, self.bounds)
        stat = report["owners"][0]
        self.assertEqual(stat["cpu"], {})
        self.assertEqual(stat["resourceSamples"]["missing"], 1)
        self.assertEqual(stat["resourceSamples"]["invalid"], 2)
        window = report["resources"]["windows"]["first"]
        self.assertIsNone(window["sampledCpuSeconds"])
        self.assertIsNone(window["cpuSeconds"])

    def test_regression(self):
        """A positive RSS with a reset CPU counter makes identity uncertain."""
        self.rows[2]["usage"]["2"]["cpu"] = 0
        report = reconcile(self.nodes, self.rows, self.bounds)
        self.assertEqual(report["resources"]["ambiguousPids"], [2])
        self.assertEqual(report["owners"][1]["cpu"], {})
        self.assertIsNone(report["resources"]["windows"]["first"]["cpuSeconds"])

    def test_reuse(self):
        """Reject a returning PID even when its counter grew during the gap."""
        self.rows[1]["samples"][0]["pid"] = 9
        self.rows[1]["usage"]["9"] = dict(cpu=0, rss=50)
        report = reconcile(self.nodes, self.rows)
        self.assertEqual(report["owners"][0]["cpu"], {"9": 0})
        self.assertEqual(report["resources"], dict(ambiguousPids=[1], windows={}))

    def test_recycled_manifest(self):
        """A missing restart observation must not hide a recycled PID."""
        self.bounds["restart"] = ((1, 8, 9, 10, 11, 12), 3, 5, 6)
        report = reconcile(self.nodes, self.rows, self.bounds)
        self.assertEqual(report["resources"]["ambiguousPids"], [1])
        self.assertEqual(report["owners"][0]["resourceSamples"]["outside"], 3)
        # Neither lifetime has a complete set of identified processes.
        for phase in report["resources"]["windows"].values():
            self.assertIsNone(phase["sampledCpuSeconds"])
            self.assertIsNone(phase["cpuSeconds"])

    def test_restart(self):
        """One reading per replacement supplies no synchronized delta."""
        self.bounds["restart"] = (tuple(range(7, 13)), 2, 3, 4)
        self.bounds["first"] = (tuple(range(1, 7)), 0, 1.25, 2)
        # The replacement generation starts with fresh counters.
        for i, sample in enumerate(self.rows[2]["samples"], 7):
            sample["pid"] = i
            self.rows[2]["usage"][str(i)] = dict(cpu=0, rss=30)
        report = reconcile(self.nodes, self.rows, self.bounds)
        self.assertEqual(report["owners"][0]["cpu"], {"1": 1, "7": 0})
        windows = report["resources"]["windows"]
        self.assertEqual(windows["first"]["excluded"], 1)
        self.assertEqual(windows["restart"]["sampledCpuSeconds"], 0)
        self.assertIsNone(windows["restart"]["cpuSeconds"])


class Milestone(unittest.IsolatedAsyncioTestCase):
    """Exercise ancestry and restart accounting without live processes."""
    async def test_startup_disconnect(self):
        """Retry a nested writer failure without dropping the prior checkpoint."""
        attempts = 0

        @asynccontextmanager
        async def connect(binary, directory):
            """Model a connection closing during initialization and then returning."""
            nonlocal attempts
            attempts += 1
            # A single startup race can fail both SDK tasks.
            if attempts == 1:
                closed = McpError(ErrorData(code=CONNECTION_CLOSED, message="Connection closed"))
                raise ExceptionGroup("SDK", [closed, ExceptionGroup("stdio", [
                    BrokenResourceError(), ConnectionResetError(), EndOfStream()])])
            yield None

        _, rows = example()
        heads = rows[1]["samples"][0]["heads"]
        with patch("milestone.connect", connect), patch("milestone.request", return_value=heads) as query:
            prior = heads["finalized"]
            failed = await sample_owner(None, None, 7, prior)
            self.assertEqual(failed, dict(pid=7, gap="disconnected", pages=[]))
            recovered = await sample_owner(None, None, 8, prior)
            call, = recovered.pop("calls")
            self.assertEqual((call["tool"], call["returned"]), ("heads", True))
            self.assertLessEqual(call["start"], call["end"])
            self.assertEqual(recovered, dict(pid=8, heads=heads, pages=[]))
            query.assert_awaited_once_with(None, "heads")

    async def test_mixed_errors(self):
        """Keep unrelated SDK, validation and filesystem failures visible."""
        # Neither an adjacent stream failure nor a similar error message is sufficient.
        for error in (ValueError("bad reply"), PermissionError(), FileNotFoundError(),
                      McpError(ErrorData(code=-32603, message="Connection closed"))):
            @asynccontextmanager
            async def connect(binary, directory):
                """Raise a mixed group while leaving the session body."""
                yield None
                raise ExceptionGroup("stdio", [BrokenResourceError(), ExceptionGroup("inner", [error])])

            with patch("milestone.connect", connect), patch("milestone.capture"):
                with self.assertRaises(ExceptionGroup) as caught:
                    await sample_owner(None, None, 7, None)
                self.assertIs(caught.exception.exceptions[1].exceptions[0], error)

    async def test_thousand(self):
        """Cross the old 256-block limit and reject a hole at the second page."""
        node, keys = fixture(1000)
        heads = answer(node, keys[-1], 1001)
        sample = dict(pages=[])

        async def query(client, tool, **args):
            """Serve exact-hash pages at one pinned revision."""
            # The initial heads reply pins all subsequent ancestry requests.
            if tool == "heads":
                return heads
            self.assertEqual(args["revision"], "1001")
            i = keys.index(args["hash"])
            return dict(heads, blocks=[block(node, k) for k in keys[i::-1][:16]], more=i >= 16)

        with patch("milestone.request", query):
            await capture(None, sample, block(node, PIN))
        self.assertEqual(len(sample.pop("calls")), 64)
        self.assertEqual(len(sample["pages"]), 63)
        first = example()[1][0]
        rows = [first, row(1, sample), dict(finished=2)]
        report = reconcile([node]*6, rows)
        self.assertEqual((report["descendants"], report["skippedSlots"], report["offChain"]), (1000, 1000, 1))
        blocks = rows[1]["samples"][3]["pages"][1]["blocks"]
        blocks[0] = blocks[1]
        with self.assertRaisesRegex(ValueError, "ancestry edge"):
            reconcile([node]*6, rows)

    async def pinned_round(self, node, keys, floor, height, error=None):
        """Serve full pages and interrupt the final request when specified."""
        prior = block(node, keys[floor]) if height != floor else None

        @asynccontextmanager
        async def connect(binary, directory):
            """Keep the per-session capture and error handling offline."""
            yield None

        heads = answer(node, keys[height], height + 1)
        cursors = iter(range(height, floor - 1, -16))

        async def query(client, tool, **args):
            """Check the exact cursor and revision of every request."""
            # A fresh session observes the latest finalized head.
            if tool == "heads":
                return heads
            cursor = next(cursors)
            self.assertEqual(args, dict(hash=keys[cursor], depth=16, revision=str(height+1)))
            # Leave all earlier replies in the failed transcript.
            if error and cursor - floor < 16:
                raise error
            blocks = [block(node, k) for k in keys[cursor::-1][:16]]
            return dict(heads, blocks=blocks, more=cursor >= 16)

        with patch("milestone.connect", connect), patch("milestone.request", query):
            sample = await sample_owner(None, None, 1, prior)
        # Place real call outcomes inside the synthetic round clock.
        for call in sample["calls"]:
            call.update(start=height, end=height)
        return row(height, sample)

    async def test_pinned_boundaries(self):
        """Restart each interrupted walk at the new tip and include the prior checkpoint."""
        floor = 3
        # The last page may include older ancestors below the non-genesis anchor.
        for distance, count in BOUNDARIES:
            with self.subTest(distance=distance):
                target = floor + distance
                node, keys = fixture(target)
                prior = block(node, keys[floor])

                rows = [
                    await self.pinned_round(node, keys, floor, floor),
                    await self.pinned_round(node, keys, floor, target-2, Gap("stale")),
                    await self.pinned_round(node, keys, floor, target-1, TimeoutError())]
                interrupted = reconcile([node]*6, rows + [dict(finished=target)])
                self.assertEqual(interrupted["descendants"], 0)
                self.assertEqual(interrupted["owners"][0]["incompleteSnapshots"],
                                 {"stale": 1, "TimeoutError": 1})
                rows.append(await self.pinned_round(node, keys, floor, target))
                rows.append(dict(finished=target+1))
                self.assertEqual(len(rows[-2]["samples"][0]["pages"]), count)
                report = reconcile([node]*6, rows)
                self.assertEqual(report["anchor"], prior)
                self.assertEqual(report["descendants"], distance)
                self.assertEqual(report["owners"][0]["reads"], 2)
                rows[-2]["samples"][0]["pages"][-1]["blocks"].pop()
                with self.assertRaisesRegex(ValueError, "page size"):
                    reconcile([node]*6, rows)

    async def test_tool_timeout(self):
        """A stalled page preserves heads timing and records the interrupted call."""
        @asynccontextmanager
        async def connect(binary, directory):
            """Avoid starting a subprocess in the timeout fixture."""
            yield None

        _, rows = example()
        replies = [rows[1]["samples"][0]["heads"], TimeoutError()]
        with patch("milestone.connect", connect), patch("milestone.request", side_effect=replies):
            sample = await sample_owner(None, None, 2, None)
        self.assertEqual(sample["gap"], "TimeoutError")
        self.assertEqual([(c["tool"], c["returned"]) for c in sample["calls"]],
                         [("heads", True), ("ancestry", False)])
        self.assertLessEqual(sample["calls"][0]["end"], sample["calls"][1]["start"])

    def test_stale_coverage(self):
        """A stale page leaves a verified prefix behind despite a timely heads reply."""
        nodes, rows = example()
        sample = rows[1]["samples"][0]
        sample.update(gap="stale", pages=[], calls=[
            dict(tool="heads", start=1.1, end=1.2, returned=True),
            dict(tool="ancestry", start=1.2, end=1.4, returned=False)])
        owner = reconcile(nodes, rows)["owners"][0]
        self.assertEqual((owner["headsReads"], owner["reads"]), (3, 2))
        self.assertEqual(owner["incompleteSnapshots"], {"stale": 1})
        self.assertEqual(owner["missingHeads"], {})
        self.assertEqual(owner["maxReadGapSeconds"], 2)
        self.assertAlmostEqual(owner["maxHeadsGapSeconds"], 1.3)
        self.assertEqual((owner["maxLagBlocks"], owner["lagBlocks"], owner["maxLagSeconds"]), (1, 0, 1))
        self.assertEqual(owner["tools"]["ancestry"]["returned"], 0)
        sample["calls"][1]["start"] = 1.1
        with self.assertRaisesRegex(ValueError, "tool interval"):
            reconcile(nodes, rows)

    def test_unresolved_lag(self):
        """Measure the tail from observed staleness and keep the count conservative."""
        nodes, rows = example()
        rows[0]["samples"][1] = dict(pid=None, pages=[], gap="offline")
        rows[2]["samples"][1].update(pages=[], gap="TimeoutError")
        result = reconcile(nodes, rows)
        owner = result["owners"][1]
        self.assertEqual(owner["missingHeads"], {"offline": 1})
        self.assertEqual(owner["maxHeadsGapSeconds"], 1.5)
        self.assertEqual(owner["lagBlocks"], 1)
        self.assertEqual(owner["maxLagSeconds"], .5)
        self.assertEqual(result["descendants"], 0)

    def test_disconnect(self):
        """Recover a returning PID while excluding another owner’s stale tail."""
        nodes, rows = example()
        rows[1]["samples"][5] = dict(pid=None, pages=[], gap="offline")
        rows[2]["samples"][5]["pid"] = 42
        rows[2]["samples"][4]["gap"] = "stale"
        rows[2]["samples"][4]["pages"] = []
        report = reconcile(nodes, rows)
        self.assertEqual((report["descendants"], report["stoppedDescendants"]), (1, 2))
        self.assertEqual(report["owners"][5]["restarts"][0]["seconds"], .5)
        self.assertEqual(report["owners"][4]["gaps"], {"stale": 1})

    def test_same_revision(self):
        """Reject a revision reused for different heads by the same owner."""
        nodes, rows = example()
        rows[1]["samples"][1]["heads"]["revision"] = "1"
        with self.assertRaisesRegex(ValueError, "divergent"):
            reconcile(nodes, rows)

    def test_corruption(self):
        """Require the entire SDK header to match the retained record."""
        # Keep the real block hash while tampering with one field at a time.
        for field in ("parent", "posteriorRoot", "slot"):
            nodes, rows = example()
            rows[1]["samples"][2]["heads"]["best"][field] = "bad"
            with self.assertRaisesRegex(ValueError, "archive mismatch"):
                reconcile(nodes, rows)

    def test_rollback(self):
        """Reject rollback even if a local journal also reports the older head."""
        nodes, rows = example()
        rows[2]["samples"][3]["heads"] = answer(nodes[0], PIN, 3)
        nodes[3]["journal"][1][2] = PIN
        with self.assertRaisesRegex(ValueError, "finality rollback"):
            reconcile(nodes, rows)

    def test_wrong_journal(self):
        """Reject a valid retained hash reported at the wrong revision."""
        nodes, rows = example()
        rows[1]["samples"][2]["heads"] = answer(nodes[0], PIN, 2)
        with self.assertRaisesRegex(ValueError, "journal finality"):
            reconcile(nodes, rows)

    def test_preexisting_prefix(self):
        """Exclude descendants present before six-owner observation began."""
        nodes, rows = example()
        report = reconcile(nodes, rows[1:])
        self.assertEqual(report["anchor"]["slot"], 2)
        self.assertEqual(report["descendants"], 1)
        self.assertEqual(report["skipped"], [[3, 3]])

    def test_partial_stale_page(self):
        """Audit every returned header even when a later request was stale."""
        nodes, rows = example()
        sample = rows[2]["samples"][3]
        sample["gap"] = "stale"
        sample["pages"][0]["blocks"][0]["posteriorRoot"] = "00"*32
        with self.assertRaisesRegex(ValueError, "ancestry edge"):
            reconcile(nodes, rows)

    def test_sibling(self):
        """Exclude an archived sibling from the common finalized chain."""
        nodes, rows = example()
        nodes[2]["journal"][1][1] = "ff"*32
        rows[1]["samples"][2]["heads"] = answer(nodes[2], "ff"*32, 2)
        with self.assertRaisesRegex(ValueError, "finalized sibling"):
            reconcile(nodes, rows)

    def test_catalog_binding(self):
        """Reject consistent SDK lies at either retained catalog revision."""
        # Both the middle checkpoint and the final one are independently bound.
        for index in (1, 2):
            nodes, rows = example()
            sample = rows[index]["samples"][0]
            key = sample["heads"]["finalized"]["hash"]
            nodes[0]["catalogs"][index+1] = (key, key, True)
            sample["heads"]["eligible"] = sample["pages"][0]["eligible"] = False
            with self.assertRaisesRegex(ValueError, "stopped catalog mismatch"):
                reconcile(nodes, rows)

    def test_wrong_best(self):
        """A valid descendant cannot replace the catalog selection at this revision."""
        nodes, rows = example()
        sample = rows[1]["samples"][0]
        key = sample["heads"]["finalized"]["hash"]
        nodes[0]["catalogs"][2] = (key, key, True)
        sample["heads"]["best"] = sample["pages"][0]["best"] = block(nodes[0], nodes[0]["finalized"])
        with self.assertRaisesRegex(ValueError, "stopped catalog mismatch"):
            reconcile(nodes, rows)

    def test_catalog_conflict(self):
        """A restart preserving revision must preserve its eligibility too."""
        catalogs = {}
        snapshot = dict(best=PIN, finalized=PIN, revision=1)
        remember_catalog(catalogs, snapshot, {b"M": bytes(173)})
        with self.assertRaisesRegex(ValueError, "conflicting stopped catalogs"):
            remember_catalog(catalogs, snapshot, {b"M": bytes(172) + bytes([1])})

    def test_short_page(self):
        """A complete join still requires the full requested page through genesis."""
        nodes, rows = example()
        page = rows[2]["samples"][0]["pages"][0]
        page["blocks"].pop()
        page["more"] = True
        with self.assertRaisesRegex(ValueError, "page size"):
            reconcile(nodes, rows)

    def test_partial(self):
        """Require an explicit end marker even after all owners responded."""
        nodes, rows = example()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            reconcile(nodes, rows[:-1])


# Allow direct opt-in execution outside routine discovery.
if __name__ == "__main__":
    unittest.main()
