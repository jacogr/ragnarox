# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Sample six independent Tiny owners, then reconcile the transcript after shutdown."""

import argparse
import asyncio
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time

from mcp.shared.exceptions import McpError

from client import connect

PIN = "161748ef07cec83b05dd71d3c6a3c599ccb5b9966e7f05daf58f0955def32f7b"
OWNERS = range(6)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


class Gap(Exception):
    """A missing SDK result cannot advance the local checkpoint."""


async def request(client, tool, **args):
    reply = await client.call_tool("chain_" + tool, args)
    data = reply.structuredContent
    check(len(reply.content) == 1 and json.loads(reply.content[0].text) == data, "SDK representations")
    if reply.isError:
        check(data in [{"error": e} for e in ("busy", "unavailable", "stale", "unknown_or_pruned")],
              "unexpected SDK error")
        raise Gap(data["error"])
    return data


async def capture(client, sample, previous):
    """Pin each new segment to one heads revision. Retry from previous on stale."""
    heads = sample["heads"] = await request(client, "heads")
    target = heads["finalized"]
    if target == previous:
        return
    key = target["hash"]
    floor = previous["slot"] if previous else 0
    ceiling = target["slot"] + 1
    while True:
        page = await request(client, "ancestry", hash=key, depth=16, revision=heads["revision"])
        sample["pages"].append(page)
        blocks = page["blocks"]
        check(1 <= len(blocks) <= 16 and blocks[-1]["slot"] < ceiling, "non-descending page")
        ceiling = blocks[-1]["slot"]
        if ceiling <= floor:
            return
        check(page["more"], "short ancestry")
        key = blocks[-1]["parent"]


async def sample_owner(binary, directory, pid, previous):
    sample = dict(pid=pid, pages=[])
    if pid is None:
        return dict(sample, gap="offline")
    try:
        async with asyncio.timeout(5):
            async with connect(binary, directory) as client:
                await capture(client, sample, previous)
    except Exception as error:
        # The SDK wraps failures from the context body in nested task groups.
        while isinstance(error, ExceptionGroup) and len(error.exceptions) == 1:
            error = error.exceptions[0]
        if isinstance(error, Gap):
            sample["gap"] = str(error)
        elif isinstance(error, McpError) and str(error) == "Connection closed":
            sample["gap"] = "disconnected"
        elif isinstance(error, (OSError, EOFError)):
            sample["gap"] = type(error).__name__
        else:
            raise
    return sample


def resources(pids):
    """Sample cumulative owner CPU and resident KiB, excluding SDK processes."""
    ids = [str(pid) for pid in pids if pid is not None]
    if not ids:
        return {}
    result = subprocess.run(["ps", "-p", ",".join(ids), "-o", "pid=,time=,rss="],
                            capture_output=True, text=True)
    check(result.returncode in (0, 1), result.stderr)
    usage = {}
    for line in result.stdout.splitlines():
        pid, elapsed, rss = line.split()
        days, _, clock = elapsed.rpartition("-")
        seconds = sum(float(v) * 60**i for i, v in enumerate(reversed(clock.split(":"))))
        usage[pid] = dict(cpu=seconds + int(days or 0) * 86400, rss=int(rss))
    return usage


async def watch(binary, base, log):
    previous = [None] * 6
    manifest = base / "processes.json"
    with log.open("x") as out:
        while not (base / "finished").exists():
            if not manifest.exists():
                await asyncio.sleep(.1)
                continue
            start = time.monotonic()
            pids = json.loads(manifest.read_text())
            check(len(pids) == 6 and all(p is None or type(p) is int and p > 0 for p in pids), "PID list")
            usage = resources(pids)
            samples = await asyncio.gather(*(sample_owner(binary, base / str(i), pids[i], previous[i])
                                             for i in OWNERS))
            for i, sample in enumerate(samples):
                if "gap" not in sample:
                    previous[i] = sample["heads"]["finalized"]
            row = dict(start=start, end=time.monotonic(), unix=time.time(), usage=usage, samples=samples)
            print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
            await asyncio.sleep(1)
        print(json.dumps({"finished": time.monotonic()}), file=out)


def path(node):
    """Index the agreed chain by descendant number, independent of slot gaps."""
    key = node["finalized"]
    chain = []
    while key is not None:
        chain.append(key)
        key = node["history"][key]["parent"]
    check(chain[-1] == PIN, "wrong genesis")
    return chain[::-1]


def block(node, key):
    value = node["history"][key]
    return dict(hash=key, slot=value["slot"], parent=value["parent"] or "00" * 32,
                posteriorRoot=value["root"])


def validate(node, ranks, sample, previous, last):
    """Check every returned header, including partial reads abandoned on stale."""
    heads = sample["heads"]
    rev = int(heads["revision"])
    check(isinstance(heads["revision"], str) and str(rev) == heads["revision"]
          and type(heads["eligible"]) is bool, "heads format")
    check(heads["source"] == "local" and heads["genesis"] == PIN and 0 < rev <= node["revision"],
          "source or revision")
    if last:
        check(rev >= int(last["revision"]), "revision rollback")
        check(rev != int(last["revision"]) or heads == last, "divergent same revision")
    final = heads["finalized"]
    revisions, targets = node["journal"]
    check(targets[bisect_right(revisions, rev) - 1] == final["hash"], "journal finality")
    for value in (heads["best"], final):
        check(value == block(node, value["hash"]), "archive mismatch")
    key = heads["best"]["hash"]
    while key != final["hash"]:
        key = node["history"][key]["parent"]
        check(key is not None, "best outside finality")
    check(final["hash"] in ranks, "finalized sibling")
    height = ranks[final["hash"]]
    if last:
        check(height >= ranks[last["finalized"]["hash"]], "finality rollback")
    cursor = height
    floor = previous if previous is not None else 0
    done = previous == height
    for page in sample["pages"]:
        check(not done and all(page[k] == v for k, v in heads.items()), "page revision or heads")
        check(1 <= len(page["blocks"]) <= 16, "page size")
        for value in page["blocks"]:
            key = value["hash"]
            check(cursor >= 0 and ranks.get(key) == cursor and value == block(node, key), "ancestry edge")
            cursor -= 1
        done = cursor < floor
        check(page["more"] == (cursor >= 0), "page continuation")
    check(done or "gap" in sample, "missing ancestry")
    return height


def reconcile(nodes, rows):
    """Report the intersection of six independently proven finalized prefixes."""
    chain = path(nodes[0])
    ranks = {key: i for i, key in enumerate(chain)}
    heights = [None] * 6
    last = [None] * 6
    pids = [None] * 6
    recovery = [None] * 6
    stats = [dict(reads=0, gaps=Counter(), cpu={}, rssKiB=0, restarts=[]) for _ in OWNERS]
    baseline = start = end = finished = None
    last_read = [None] * 6
    longest = 0
    for row in rows:
        check(finished is None, "data after finish")
        if "finished" in row:
            finished = row["finished"]
            continue
        check(len(row["samples"]) == 6 and row["start"] <= row["end"], "sample format")
        if start is None:
            start = row["start"]
            end = start
        check(row["start"] >= end, "sample order")
        longest = max(longest, row["end"] - end)
        end = row["end"]
        # Freeze the peer target from the preceding complete sampling round.
        before = heights.copy()
        for i, sample in enumerate(row["samples"]):
            stat = stats[i]
            pid = sample["pid"]
            if pid is not None:
                if pids[i] is not None and pid != pids[i]:
                    target = max((h for j, h in enumerate(before) if i != j and h is not None), default=0)
                    recovery[i] = dict(start=row["start"] - start, peerTarget=chain[target], seconds=None)
                    stat["restarts"].append(recovery[i])
                pids[i] = pid
                usage = row["usage"].get(str(pid))
                if usage:
                    stat["cpu"][str(pid)] = usage["cpu"]
                    stat["rssKiB"] = max(stat["rssKiB"], usage["rss"])
            if "heads" in sample:
                height = validate(nodes[i], ranks, sample, heights[i], last[i])
                last[i] = sample["heads"]
            else:
                check("gap" in sample and not sample["pages"], "missing heads")
            if "gap" in sample:
                stat["gaps"][sample["gap"]] += 1
                continue
            check(pid is not None, "offline answer")
            heights[i] = height
            stat["reads"] += 1
            stat["maxReadGapSeconds"] = max(stat.get("maxReadGapSeconds", 0), end - (last_read[i] or start))
            last_read[i] = end
            event = recovery[i]
            if event and height >= ranks[event["peerTarget"]]:
                event["seconds"] = end - start - event["start"]
                recovery[i] = None
        if baseline is None and None not in heights:
            baseline = min(heights)
    check(baseline is not None and finished is not None and finished >= end, "incomplete six-owner log")
    for i, stat in enumerate(stats):
        stat["maxReadGapSeconds"] = max(stat["maxReadGapSeconds"], finished - last_read[i])
        stat["lastConfirmed"] = chain[heights[i]]
    common = min(heights)
    live = [block(nodes[0], k) for k in chain[baseline:common + 1]]
    skipped = [[a["slot"] + 1, b["slot"] - 1] for a, b in zip(live, live[1:])
               if b["slot"] > a["slot"] + 1]
    return dict(anchor=live[0], common=live[-1], descendants=common - baseline,
                stoppedDescendants=len(chain) - 1 - baseline, skipped=skipped,
                skippedSlots=sum(b - a + 1 for a, b in skipped),
                offChain=len({k for n in nodes for k in n["history"] if k not in ranks}),
                owners=stats, elapsed=finished - start, longestRoundSeconds=longest)


def audit(base, log, rotating=False):
    """Only the stopped phase imports the storage and vote verifiers."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "storage"))
    from restart import agreement, compare, inspect, read_stopped

    nodes = []
    options = {"rotating": True} if rotating else {}
    closed = [(base / f"{i}.closed").exists() for i in OWNERS]
    check(not any(closed) or all(closed), "partial restart snapshot")
    for i in OWNERS:
        directory = base / str(i)
        rows = read_stopped(directory)
        node = inspect(rows, "3", True, expected_genesis=bytes.fromhex(PIN), **options)
        check(node["position"] == i, "misplaced owner")
        # inspect authenticates the complete RXGJ chain before indexing its targets.
        journal = [(0, PIN)] + sorted((int.from_bytes(k[4:], "little"), v[132:164].hex())
                                      for k, v in rows.items() if k.startswith(b"RXGJ") and len(k) == 12)
        node["journal"] = tuple(zip(*journal))
        if closed[i]:
            old = inspect(read_stopped(base / f"{i}.closed"), "3", True,
                          expected_genesis=bytes.fromhex(PIN), **options)
            compare(old, node)
        nodes.append(node)
        del rows
    evidence = agreement(nodes)
    with log.open() as stream:
        report = reconcile(nodes, map(json.loads, stream))
    for i, stat in enumerate(report["owners"]):
        stat["archiveBytes"] = (base / str(i) / "node.sqlite").stat().st_size
    report["stopped"] = evidence
    report["comparedRestartSnapshots"] = all(closed)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    live = commands.add_parser("watch")
    live.add_argument("binary", type=Path)
    stopped = commands.add_parser("audit")
    stopped.add_argument("--rotating", action="store_true")
    stopped.add_argument("--minimum", type=int)
    for command in (live, stopped):
        command.add_argument("base", type=Path)
        command.add_argument("log", type=Path)
    args = parser.parse_args()
    if args.action == "watch":
        asyncio.run(watch(args.binary, args.base, args.log))
    else:
        result = audit(args.base, args.log, args.rotating)
        print(json.dumps(result, indent=2))
        if args.minimum is not None:
            check(result["descendants"] >= args.minimum > 0, "insufficient live descendants")
            check(result["common"]["hash"] == result["stopped"]["finalized"], "unobserved final tip")
            check(all(r["seconds"] is not None for s in result["owners"] for r in s["restarts"]),
                  "unconfirmed recovery")
