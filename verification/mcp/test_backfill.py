# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay independent owner sessions with moving heads, gaps and unrelated siblings."""

import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backfill import Walk, watch_independent
from milestone import PIN, Gap, block, reconcile, sample_owner
from test_milestone import BOUNDARIES, answer, fixture


def poll(node, keys, i, t, height, cursor, *, pinned=True, gap=None, pid=None):
    """Provide one page at the explicit requested hash or a failed attempt."""
    heads = answer(node, keys[height], height + 1)
    selector = dict(hash=keys[cursor], depth=16)
    # Only a new segment starts at the current heads revision.
    if pinned:
        selector["revision"] = heads["revision"]
    sample = dict(pid=pid or i+1, heads=heads, pages=[], selector=selector)
    # The next poll retries the exact same hash following an interruption.
    if gap:
        sample["gap"] = gap
    # Successful calls carry one complete page.
    else:
        blocks = [block(node, k) for k in keys[cursor::-1][:16]]
        sample["pages"] = [dict(heads, blocks=blocks, more=cursor >= 16)]
    sample["calls"] = [
        dict(tool="heads", start=t, end=t + .1, returned=True),
        dict(tool="ancestry", start=t + .2, end=t + .4, returned=gap is None)]
    return dict(owner=i, start=t, end=t + .5, samples=[sample], usage={})


def panel():
    """Let one owner lag behind while five peers complete their own checkpoints."""
    node, keys = fixture(35)
    rows = [dict(independent=0)]
    rows.extend(poll(node, keys, i, 0, 0, 0) for i in range(6))
    rows.extend(poll(node, keys, i, 1, 10, 10) for i in range(5))
    rows.append(poll(node, keys, 5, 1, 10, 10, gap="stale"))
    rows.append(poll(node, keys, 5, 2, 20, 10, pinned=False, gap="TimeoutError"))
    rows.append(poll(node, keys, 5, 3, 35, 10, pinned=False, pid=45))
    rows.append(dict(finished=4))
    return [node]*6, rows, keys


class Backfill(unittest.IsolatedAsyncioTestCase):
    """Check that independent polling preserves the strict count and never hides forks."""

    def test_restart(self):
        """A newer head cannot redirect a pending page or inflate the count."""
        nodes, rows, keys = panel()
        result = reconcile(nodes, rows)
        self.assertEqual(result["descendants"], 10)
        owner = result["owners"][5]
        self.assertEqual(owner["lastObserved"], keys[35])
        self.assertEqual(owner["lastConfirmed"], keys[10])
        self.assertEqual(owner["lagBlocks"], 25)
        self.assertEqual(owner["reads"], 1)
        self.assertEqual(owner["backfills"], 1)
        self.assertEqual(owner["restarts"][0]["seconds"], .5)

    def test_partial(self):
        """Only a complete sequence of bounded pages can advance the shared count."""
        nodes, rows, keys = panel()
        rows.pop()
        # A first page covering heights 35 through 20 cannot certify the join to 10.
        for i in range(6):
            rows.append(poll(nodes[i], keys, i, 4, 35, 35, pid=45 if i==5 else i+1))
        self.assertEqual(reconcile(nodes, rows+[dict(finished=5)])["descendants"], 10)
        rows.extend(poll(nodes[i], keys, i, 5, 35, 19, pinned=False, pid=45 if i==5 else i+1)
                    for i in range(6))
        self.assertEqual(reconcile(nodes, rows+[dict(finished=6)])["descendants"], 35)

    def test_fork(self):
        """Even a retained sibling with an authentic root cannot fill a finalized gap."""
        nodes, rows, _ = panel()
        rows[-2]["samples"][0]["pages"][0]["blocks"][2] = block(nodes[0], "ff"*32)
        with self.assertRaisesRegex(ValueError, "ancestry edge"):
            reconcile(nodes, rows)

    def test_redirect(self):
        """Changing a resumed request to the moving tip must be detected."""
        nodes, rows, keys = panel()
        rows[-2]["samples"][0]["selector"]["hash"] = keys[35]
        with self.assertRaisesRegex(ValueError, "backfill selector"):
            reconcile(nodes, rows)

    def test_metadata(self):
        """An unpinned reply still has to agree with its own local revision."""
        nodes, rows, _ = panel()
        rows[-2]["samples"][0]["pages"][0]["eligible"] = False
        with self.assertRaisesRegex(ValueError, "divergent"):
            reconcile(nodes, rows)

    def test_later_revision(self):
        """Validate a newer page revision separately from the preceding heads reply."""
        nodes, rows, keys = panel()
        rows[-2]["samples"][0]["heads"] = answer(nodes[0], keys[21], 22)
        result = reconcile(nodes, rows)
        self.assertEqual(result["descendants"], 10)
        self.assertEqual(result["owners"][5]["lastObserved"], keys[35])

    def test_long_walk(self):
        """One thousand new blocks take 63 bounded polls per owner without a height cap."""
        node, keys = fixture(1000)
        rows = [dict(independent=0)]
        rows.extend(poll(node, keys, i, 0, 0, 0) for i in range(6))
        # The first page is revision-pinned and all subsequent requests use exact hashes.
        for t, cursor in enumerate(range(1000, -1, -16), 1):
            rows.extend(poll(node, keys, i, t, 1000, cursor, pinned=t == 1) for i in range(6))
        result = reconcile([node]*6, rows + [dict(finished=64)])
        self.assertEqual((result["descendants"], result["skippedSlots"]), (1000, 1000))
        self.assertEqual(result["owners"][0]["tools"]["ancestry"]["attempts"], 64)

    def test_moving_boundaries(self):
        """A restarted owner must join the frozen target before proving a newer peer tip."""
        floor = 3
        # A stale first request and a timeout on the joining page leave the cursor intact.
        for distance, count in BOUNDARIES:
            with self.subTest(distance=distance):
                target = floor + distance
                latest = target + 1
                node, keys = fixture(latest)
                rows = [dict(independent=0)]
                rows.extend(poll(node, keys, i, 0, floor, floor) for i in range(6))
                rows.append(poll(node, keys, 5, 1, target, target, gap="stale"))
                # Five peers finish the newer target before the replacement PID appears.
                for t, cursor in enumerate(range(latest, floor-1, -16), 2):
                    rows.extend(poll(node, keys, i, t, latest, cursor, pinned=t == 2) for i in range(5))
                cursor = target
                # Only successful pages consume a cursor.
                for _ in range(count-1):
                    t += 1
                    rows.append(poll(node, keys, 5, t, latest, cursor, pinned=False))
                    cursor -= 16
                t += 1
                rows.append(poll(node, keys, 5, t, latest, cursor, pinned=False, pid=45, gap="TimeoutError"))
                failed = reconcile([node]*6, rows + [dict(finished=t+1)])
                self.assertEqual(failed["descendants"], 0)
                rows.append(poll(node, keys, 5, t+1, latest, cursor, pinned=False, pid=45))
                result = reconcile([node]*6, rows + [dict(finished=t+2)])
                owner = result["owners"][5]
                self.assertEqual(result["descendants"], distance)
                self.assertEqual((owner["lastConfirmed"], owner["lastObserved"]), (keys[target], keys[latest]))
                self.assertEqual((owner["reads"], owner["backfills"], owner["lagBlocks"]), (1, 1, 1))
                self.assertEqual(owner["gaps"]["pending"], count-1)
                self.assertEqual(owner["restarts"], [dict(start=t, peerTarget=keys[latest], seconds=None)])
                rows.append(poll(node, keys, 5, t+2, latest, latest, pid=45))
                recovered = reconcile([node]*6, rows + [dict(finished=t+3)])
                self.assertEqual(recovered["descendants"], distance+1)
                self.assertEqual(recovered["owners"][5]["restarts"][0]["seconds"], 2.5)

    def test_wrong_owner_order(self):
        """Overlapping polls on the same identity cannot be serialized after the fact."""
        nodes, rows, _ = panel()
        rows[-2]["start"] = 2.4
        with self.assertRaisesRegex(ValueError, "poll order"):
            reconcile(nodes, rows)

    def test_changed_page_source(self):
        """An exact-hash recovery cannot substitute another chain or revision."""
        nodes, rows, _ = panel()
        rows[-2]["samples"][0]["pages"][0]["genesis"] = "ee"*32
        with self.assertRaisesRegex(ValueError, "source or revision"):
            reconcile(nodes, rows)

    async def test_live_retry(self):
        """Exercise actual capture and reconnect with the SDK boundary stubbed."""
        @asynccontextmanager
        async def connect(binary, directory):
            """Supply a separate context on every poll."""
            yield None

        nodes, rows, keys = panel()
        walk = Walk(PIN)
        walk.tip = block(nodes[0], PIN)
        replies = [answer(nodes[0], keys[10], 11), Gap("stale"),
                   answer(nodes[0], keys[35], 36), rows[-2]["samples"][0]["pages"][0]]
        with patch("milestone.connect", connect), patch("milestone.request", side_effect=replies):
            first = await sample_owner(None, None, 6, walk)
            self.assertEqual(first["gap"], "stale")
            self.assertEqual(walk.tip["hash"], PIN)
            second = await sample_owner(None, None, 45, walk)
            self.assertEqual(second["selector"], dict(hash=keys[10], depth=16))
            self.assertEqual(walk.tip["hash"], keys[10])

    async def test_scheduler(self):
        """A blocked owner cannot hold up the other five sessions."""
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            log = base/"observations"
            (base/"processes.json").write_text(json.dumps(list(range(1,7))))
            ready = asyncio.Event()
            seen = set()

            async def sample(binary, directory, pid, walk):
                """Wait for all five healthy completions before releasing owner 0."""
                # Owner zero remains stuck while five other tasks flush their replies.
                if pid == 1:
                    await ready.wait()
                    self.assertEqual(len(log.read_text().splitlines()), 6)
                    (base/"finished").touch()
                # Healthy owners finish without waiting for the slow session.
                else:
                    seen.add(pid)
                    # Wake the slow task only after all peers reached the observer.
                    if len(seen) == 5:
                        ready.set()
                return dict(pid=pid, pages=[], gap="disconnected")

            await asyncio.wait_for(watch_independent(None, base, log, PIN, sample, lambda pids:{}), 3)
            rows = list(map(json.loads, log.read_text().splitlines()))
            self.assertEqual(sorted(r["owner"] for r in rows[1:-1]), [1,2,3,4,5])


# Run only on request, outside normal project tests.
if __name__ == "__main__":
    unittest.main()
