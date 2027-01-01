# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Synthetic transcript checks for the opt-in six-owner observer."""

import copy
import unittest
from unittest.mock import patch

from milestone import PIN, block, capture, reconcile


def fixture(count):
    keys = [PIN] + [f"{i:064x}" for i in range(1, count + 1)]
    history = {key: dict(slot=2*i, parent=keys[i-1] if i else None, root="ab"*32)
               for i, key in enumerate(keys)}
    history["ff"*32] = dict(slot=1, parent=PIN, root="cd"*32)
    return dict(history=history, revision=count + 2, finalized=keys[-1],
                journal=(list(range(1, count+2)), keys)), keys


def answer(node, key, revision):
    return dict(source="local", genesis=PIN, revision=str(revision), eligible=True,
                best=block(node, key), finalized=block(node, key))


def row(t, sample):
    return dict(start=t, end=t+.5, usage={}, samples=[dict(copy.deepcopy(sample), pid=i+1) for i in range(6)])


def example():
    node, keys = fixture(2)
    rows = []
    for i, key in enumerate(keys):
        heads = answer(node, key, i+1)
        page = dict(heads, blocks=[block(node, k) for k in keys[i::-1]], more=False)
        rows.append(row(i, dict(heads=heads, pages=[page])))
    return [copy.deepcopy(node) for _ in range(6)], rows + [dict(finished=3)]


class Milestone(unittest.IsolatedAsyncioTestCase):
    async def test_thousand(self):
        node, keys = fixture(1000)
        heads = answer(node, keys[-1], 1001)
        sample = dict(pages=[])

        async def query(client, tool, **args):
            if tool == "heads":
                return heads
            self.assertEqual(args["revision"], "1001")
            i = keys.index(args["hash"])
            return dict(heads, blocks=[block(node, k) for k in keys[i::-1][:16]], more=i >= 16)

        with patch("milestone.request", query):
            await capture(None, sample, block(node, PIN))
        self.assertEqual(len(sample["pages"]), 63)
        first = example()[1][0]
        rows = [first, row(1, sample), dict(finished=2)]
        report = reconcile([node]*6, rows)
        self.assertEqual((report["descendants"], report["skippedSlots"], report["offChain"]), (1000, 1000, 1))
        rows[1]["samples"][3]["pages"][1]["blocks"].pop(0)
        with self.assertRaisesRegex(ValueError, "ancestry edge"):
            reconcile([node]*6, rows)

    def test_disconnect(self):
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
        nodes, rows = example()
        rows[1]["samples"][1]["heads"]["revision"] = "1"
        with self.assertRaisesRegex(ValueError, "divergent"):
            reconcile(nodes, rows)

    def test_corruption(self):
        for field in ("parent", "posteriorRoot", "slot"):
            nodes, rows = example()
            rows[1]["samples"][2]["heads"]["best"][field] = "bad"
            with self.assertRaisesRegex(ValueError, "archive mismatch"):
                reconcile(nodes, rows)

    def test_rollback(self):
        nodes, rows = example()
        rows[2]["samples"][3]["heads"] = answer(nodes[0], PIN, 3)
        nodes[3]["journal"][1][2] = PIN
        with self.assertRaisesRegex(ValueError, "finality rollback"):
            reconcile(nodes, rows)

    def test_wrong_journal(self):
        nodes, rows = example()
        rows[1]["samples"][2]["heads"] = answer(nodes[0], PIN, 2)
        with self.assertRaisesRegex(ValueError, "journal finality"):
            reconcile(nodes, rows)

    def test_preexisting_prefix(self):
        nodes, rows = example()
        report = reconcile(nodes, rows[1:])
        self.assertEqual(report["anchor"]["slot"], 2)
        self.assertEqual(report["descendants"], 1)
        self.assertEqual(report["skipped"], [[3, 3]])

    def test_partial_stale_page(self):
        nodes, rows = example()
        sample = rows[2]["samples"][3]
        sample["gap"] = "stale"
        sample["pages"][0]["blocks"][0]["posteriorRoot"] = "00"*32
        with self.assertRaisesRegex(ValueError, "ancestry edge"):
            reconcile(nodes, rows)

    def test_sibling(self):
        nodes, rows = example()
        nodes[2]["journal"][1][1] = "ff"*32
        rows[1]["samples"][2]["heads"] = answer(nodes[2], "ff"*32, 2)
        with self.assertRaisesRegex(ValueError, "finalized sibling"):
            reconcile(nodes, rows)

    def test_partial(self):
        nodes, rows = example()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            reconcile(nodes, rows[:-1])


if __name__ == "__main__":
    unittest.main()
