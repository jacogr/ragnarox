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

from anyio import BrokenResourceError, ClosedResourceError, EndOfStream
from mcp.shared.exceptions import McpError
from mcp.types import CONNECTION_CLOSED

from backfill import Walk, watch_independent
from client import connect
from sampling import Coverage, ResourceUsage

PIN = "161748ef07cec83b05dd71d3c6a3c599ccb5b9966e7f05daf58f0955def32f7b"
OWNERS = range(6)


def check(ok, reason):
    """Keep transcript checks active under optimized Python."""
    # Stop at the first inconsistency so no invalid count escapes.
    if not ok:
        raise ValueError(reason)


class Gap(Exception):
    """A missing SDK result cannot advance the local checkpoint."""


async def request(client, tool, **args):
    """Require matching MCP representations before classifying a tool reply."""
    reply = await client.call_tool("chain_" + tool, args)
    data = reply.structuredContent
    check(len(reply.content) == 1 and json.loads(reply.content[0].text) == data, "SDK representations")
    # Only documented transient errors can leave a gap in the evidence.
    if reply.isError:
        check(data in [{"error": e} for e in ("busy", "unavailable", "stale", "unknown_or_pruned")],
              "unexpected SDK error")
        raise Gap(data["error"])
    return data


async def measured(client, sample, tool, **args):
    """Retain tool boundaries on stale replies, session timeout and disconnect."""
    call = dict(tool=tool, start=time.monotonic(), returned=False)
    sample.setdefault("calls", []).append(call)
    # The outcome reflects successful SDK validation independently of later pages.
    try:
        data = await request(client, tool, **args)
        call["returned"] = True
        return data
    # Cancellation during the tool still needs an end timestamp.
    finally:
        call["end"] = time.monotonic()


async def capture(client, sample, previous):
    """Pin each new segment to one heads revision. Retry from previous on stale."""
    heads = sample["heads"] = await measured(client, sample, "heads")
    # Independent sessions pin a fresh target and resume only its exact parent.
    if isinstance(previous, Walk):
        selector = previous.select(heads)
        # A repeated verified tip needs only the new heads observation.
        if selector:
            sample["selector"] = selector
            sample["pages"].append(await measured(client, sample, "ancestry", **selector))
        return
    target = heads["finalized"]
    # An unchanged tip already has a verified segment in the transcript.
    if target == previous:
        return
    key = target["hash"]
    floor = previous["slot"] if previous else 0
    ceiling = target["slot"] + 1
    # Walk explicit parent hashes without a fixed limit on the number of pages.
    while True:
        page = await measured(client, sample, "ancestry", hash=key, depth=16, revision=heads["revision"])
        sample["pages"].append(page)
        blocks = page["blocks"]
        check(1 <= len(blocks) <= 16 and blocks[-1]["slot"] < ceiling, "non-descending page")
        ceiling = blocks[-1]["slot"]
        # Include the prior checkpoint so replay can check the join.
        if ceiling <= floor:
            return
        check(page["more"], "short ancestry")
        key = blocks[-1]["parent"]


def disconnected(error):
    """Recognize only closed SDK transports, including concurrent reader and writer errors."""
    # A protocol failure alongside a broken pipe must still abort the run.
    if isinstance(error, ExceptionGroup):
        return all(disconnected(child) for child in error.exceptions)
    # The SDK generates this reply for outstanding requests when the stream closes.
    if isinstance(error, McpError):
        return error.error.code == CONNECTION_CLOSED and str(error) == "Connection closed"
    return isinstance(error, (BrokenResourceError, ClosedResourceError, EndOfStream, EOFError, ConnectionError))


async def sample_owner(binary, directory, pid, previous):
    """Bound one owner session and retain evidence obtained before a disconnect."""
    sample = dict(pid=pid, pages=[])
    # Distinguish a scheduled absence from an unresponsive running process.
    if pid is None:
        return dict(sample, gap="offline")
    # A fresh session lets each owner recover independently next round.
    try:
        async with asyncio.timeout(5):
            async with connect(binary, directory) as client:
                await capture(client, sample, previous)
    # Keep transport failures separate from malformed or contradictory data.
    except Exception as error:
        # The SDK wraps failures from the context body in nested task groups.
        while isinstance(error, ExceptionGroup) and len(error.exceptions) == 1:
            error = error.exceptions[0]
        # Preserve the tool error, including a stale revision during paging.
        if isinstance(error, Gap):
            sample["gap"] = str(error)
        # A process may exit during SDK initialization.
        elif disconnected(error):
            sample["gap"] = "disconnected"
        # The per-owner budget can expire even if the transport stays open.
        elif isinstance(error, TimeoutError):
            sample["gap"] = type(error).__name__
        # Protocol violations and unexpected exceptions must abort capture.
        else:
            raise
    # Advance only after successful SDK cleanup, just like the strict watcher.
    if isinstance(previous, Walk) and "gap" not in sample and sample["pages"]:
        previous.advance(sample["pages"][0])
    return sample


def resources(pids):
    """Sample cumulative owner CPU and resident KiB, excluding SDK processes."""
    ids = [str(pid) for pid in pids if pid is not None]
    # A cold restart can leave the entire panel offline.
    if not ids:
        return {}
    result = subprocess.run(["ps", "-p", ",".join(ids), "-o", "pid=,time=,rss="],
                            capture_output=True, text=True)
    check(result.returncode in (0, 1), result.stderr)
    usage = {}
    # Accept both Darwin and Linux elapsed CPU formats.
    for line in result.stdout.splitlines():
        pid, elapsed, rss = line.split()
        days, _, clock = elapsed.rpartition("-")
        seconds = sum(float(v) * 60**i for i, v in enumerate(reversed(clock.split(":"))))
        usage[pid] = dict(cpu=seconds + int(days or 0) * 86400, rss=int(rss))
    return usage


async def watch(binary, base, log):
    """Write complete rounds in owner order without controlling validator lifetimes."""
    previous = [None] * 6
    manifest = base / "processes.json"
    # Refuse to append a second run to existing evidence.
    with log.open("x") as out:
        # Only the controller knows when the last process has stopped.
        while not (base / "finished").exists():
            # Allow the watcher to start before fixture preparation.
            if not manifest.exists():
                await asyncio.sleep(.1)
                continue
            start = time.monotonic()
            pids = json.loads(manifest.read_text())
            check(len(pids) == 6 and all(p is None or type(p) is int and p > 0 for p in pids), "PID list")
            usage = resources(pids)
            samples = await asyncio.gather(*(sample_owner(binary, base / str(i), pids[i], previous[i])
                                             for i in OWNERS))
            # Retain an independent cursor for each original owner.
            for i, sample in enumerate(samples):
                # Incomplete paging must retry from the last successful checkpoint.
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
    # The stopped audit already checked strict parent ordering.
    while key is not None:
        chain.append(key)
        key = node["history"][key]["parent"]
    check(chain[-1] == PIN, "wrong genesis")
    return chain[::-1]


def block(node, key):
    """Project a stopped commitment into the exact SDK header representation."""
    value = node["history"][key]
    return dict(hash=key, slot=value["slot"], parent=value["parent"] or "00" * 32,
                posteriorRoot=value["root"])


def remember_catalog(catalogs, snapshot, rows):
    """Index the selection and eligibility already authenticated by inspect."""
    value = (snapshot["best"], snapshot["finalized"], bool(rows[b"M"][172]))
    check(catalogs.setdefault(snapshot["revision"], value) == value, "conflicting stopped catalogs")


def validate_heads(node, ranks, heads, last):
    """Bind the metadata of each reply to its own stopped revision."""
    rev = int(heads["revision"])
    check(isinstance(heads["revision"], str) and str(rev) == heads["revision"]
          and type(heads["eligible"]) is bool, "heads format")
    check(heads["source"] == "local" and heads["genesis"] == PIN and 0 < rev <= node["revision"],
          "source or revision")
    # Revision numbers have meaning only within this owner.
    if last:
        check(rev >= int(last["revision"]), "revision rollback")
        check(rev != int(last["revision"]) or heads == last, "divergent same revision")
    final = heads["finalized"]
    # A retained RXM1 snapshot also authenticates the exact local selection.
    if rev in node["catalogs"]:
        check((heads["best"]["hash"], final["hash"], heads["eligible"]) == node["catalogs"][rev],
              "stopped catalog mismatch")
    revisions, targets = node["journal"]
    check(targets[bisect_right(revisions, rev) - 1] == final["hash"], "journal finality")
    # Check even temporary best branches against retained commitments.
    for value in (heads["best"], final):
        check(value == block(node, value["hash"]), "archive mismatch")
    key = heads["best"]["hash"]
    # Best may move between siblings above the finalized prefix.
    while key != final["hash"]:
        key = node["history"][key]["parent"]
        check(key is not None, "best outside finality")
    check(final["hash"] in ranks, "finalized sibling")
    height = ranks[final["hash"]]
    # A newer revision cannot undo previously observed finality.
    if last:
        check(height >= ranks[last["finalized"]["hash"]], "finality rollback")
    return height


def validate_page(node, ranks, page, cursor):
    """Match the full page to consecutive stopped commitments at the requested rank."""
    check(len(page["blocks"]) == min(16, cursor + 1), "page size")
    # Every block must occupy the precise rank on the agreed finalized path.
    for value in page["blocks"]:
        key = value["hash"]
        check(ranks.get(key) == cursor and value == block(node, key), "ancestry edge")
        cursor -= 1
    check(page["more"] == (cursor >= 0), "page continuation")
    return cursor


def validate(node, ranks, sample, previous, last):
    """Check every returned header, including partial reads abandoned on stale."""
    heads = sample["heads"]
    height = validate_heads(node, ranks, heads, last)
    cursor = height
    floor = previous if previous is not None else 0
    done = previous == height
    # Every page must preserve the initial revision and both heads.
    for page in sample["pages"]:
        check(not done and all(page[k] == v for k, v in heads.items()), "page revision or heads")
        cursor = validate_page(node, ranks, page, cursor)
        done = cursor < floor
    check(done or "gap" in sample, "missing ancestry")
    return height


def validate_poll(node, ranks, sample, walk, last):
    """Replay the bounded selector without trusting any claimed cursor or progress."""
    heads = sample["heads"]
    height = validate_heads(node, ranks, heads, last)
    selector = walk.select(heads)
    check(sample.get("selector") == selector, "backfill selector")
    check(len(sample.get("calls", [])) == 1 + int(selector is not None), "backfill calls")
    pages = sample["pages"]
    check(len(pages) <= int(selector is not None), "backfill budget")
    # A gap can interrupt the call or occur after the page was returned.
    if not pages:
        check(selector is None or "gap" in sample, "missing backfill page")
        return height, heads
    page = pages[0]
    meta = {k: page[k] for k in heads}
    # A pinned request is a strict snapshot diagnostic even during backfill.
    if "revision" in selector:
        check(meta == heads, "pinned reply changed")
    validate_heads(node, ranks, meta, heads)
    cursor = ranks[selector["hash"]]
    validate_page(node, ranks, page, cursor)
    # A failed session cannot advance the cursor, even when it logged a reply.
    if "gap" not in sample:
        walk.advance(page)
    return height, meta


def resource_lifetimes(base):
    """Use optional stopped controller evidence to bound simultaneous readings."""
    path = base / "lifecycle.jsonl"
    # Legacy and independently sampled runs may have no controller timeline.
    if not path.exists():
        return {}
    events = {}
    # Never overwrite an earlier boundary with a second marker.
    for line in path.read_text().splitlines():
        item = json.loads(line)
        check(item["event"] not in events, "duplicate lifecycle event")
        events[item["event"]] = item["monotonic_ns"] / 1e9
    windows = {}
    previous = 0
    # Keep replaced owners separate even if a PID is recycled.
    for phase in ("first", "restart"):
        # Skip the replacement window on runs without a restart.
        if phase + "_launch" not in events:
            continue
        launch, stop, closed = (events[phase + "_" + tag] for tag in ("launch", "stop", "closed"))
        check(previous <= launch < stop <= closed, "resource lifetime order")
        previous = closed
        ids = tuple(int((base / f"{i}.{phase}.pid").read_text()) for i in OWNERS)
        check(all(pid > 0 for pid in ids), "resource PID")
        windows[phase] = (ids, launch, stop, closed)
    return windows


def reconcile(nodes, rows, lifetimes=None):
    """Report the intersection of six independently proven finalized prefixes."""
    chain = path(nodes[0])
    ranks = {key: i for i, key in enumerate(chain)}
    heights = [None] * 6
    last = [None] * 6
    pids = [None] * 6
    recovery = [None] * 6
    stats = [dict(reads=0, gaps=Counter(), cpu={}, rssKiB=0, restarts=[]) for _ in OWNERS]
    usage = ResourceUsage(lifetimes)
    baseline = start = end = finished = None
    last_read = [None] * 6
    coverage = [Coverage() for _ in OWNERS]
    longest = 0
    walks = None
    prior_end = [None] * 6
    advances = [[] for _ in OWNERS]
    # Stream long runs without retaining every SDK reply in memory.
    for row in rows:
        check(finished is None, "data after finish")
        # Independent poll completions can overlap but never within one owner.
        if "independent" in row:
            check(start is None, "duplicate start")
            start = end = row["independent"]
            walks = [Walk(PIN) for _ in OWNERS]
            last_read = [start] * 6
            # Count initial scheduler delay for every independent session.
            for tracker in coverage:
                tracker.last = start
            continue
        # The closing marker prevents a truncated run from looking complete.
        if "finished" in row:
            finished = row["finished"]
            continue
        check(row["start"] <= row["end"], "sample format")
        # Measure elapsed time from the first process sample.
        if start is None:
            start = row["start"]
            end = start
        # Emit individual samples in completion order while preserving owner order.
        if walks:
            owner = row["owner"]
            check(type(owner) is int and owner in OWNERS and len(row["samples"]) == 1, "poll owner")
            check(row["start"] >= (prior_end[owner] or start) and row["end"] >= end, "poll order")
            prior_end[owner] = row["end"]
            before = [history[bisect_right(history, (row["start"], len(chain))) - 1][1]
                      if history and history[0][0] <= row["start"] else None for history in advances]
            longest = max(longest, row["end"] - row["start"])
        # Legacy rounds sample all six original identities together.
        else:
            check(len(row["samples"]) == 6 and "owner" not in row, "sample format")
            check(row["start"] >= end, "sample order")
            longest = max(longest, row["end"] - end)
            before = heights.copy()
            owner = 0
        end = row["end"]
        usage.observe(row, owner)
        # Retain position ordering even after the active roster changes.
        for i, sample in enumerate(row["samples"], owner):
            stat = stats[i]
            pid = sample["pid"]
            # Keep the last known PID through planned offline intervals.
            if pid is not None:
                # Use the new PID as the first observed evidence of a restart.
                if pids[i] is not None and pid != pids[i]:
                    target = max((h for j, h in enumerate(before) if i != j and h is not None), default=0)
                    recovery[i] = dict(start=row["start"] - start, peerTarget=chain[target], seconds=None)
                    stat["restarts"].append(recovery[i])
                pids[i] = pid
            height = None
            # Even a stale ancestry walk may contain a successful heads reply.
            if "heads" in sample:
                check(pid is not None, "offline answer")
                # A recovery page may report a later revision than the heads call.
                if walks:
                    height, last[i] = validate_poll(nodes[i], ranks, sample, walks[i], last[i])
                # A legacy snapshot must bind every page to the same heads revision.
                else:
                    height = validate(nodes[i], ranks, sample, heights[i], last[i])
                    last[i] = sample["heads"]
            # An unavailable session cannot supply any ancestry evidence.
            else:
                check("gap" in sample and not sample["pages"] and "selector" not in sample, "missing heads")
            backfilled = False
            verified = heights[i] if "gap" in sample else height
            # A bounded walk can progress without providing a pinned snapshot.
            if walks and height is not None:
                tip = walks[i].tip
                verified = ranks[tip["hash"]] if tip else None
                height = ranks[last[i]["finalized"]["hash"]]
                # Derive incomplete and recovered states from replay, never from input flags.
                if "gap" not in sample:
                    # A pending segment has not yet joined the old tip.
                    if walks[i].target is not None:
                        sample = dict(sample, gap="pending")
                    # A hash-only join verifies ancestry without a pinned snapshot.
                    elif sample.get("selector") and "revision" not in sample["selector"]:
                        sample = dict(sample, gap="backfilled")
                        backfilled = True
                        stat["backfills"] = stat.get("backfills", 0) + 1
            coverage[i].observe(sample, row["start"], end, height, verified)
            # Count the interruption without advancing the verified prefix.
            if "gap" in sample:
                stat["gaps"][sample["gap"]] += 1
                # Only a successfully joined frozen target may advance outside a snapshot.
                if not backfilled:
                    continue
            # Only ordinary pinned successes contribute to snapshot coverage.
            else:
                stat["reads"] += 1
                stat["maxReadGapSeconds"] = max(stat.get("maxReadGapSeconds", 0), end - (last_read[i] or start))
                last_read[i] = end
            # Keep a time index for peer targets preceding an overlapping restart.
            if walks and verified != heights[i]:
                advances[i].append((end, verified))
            heights[i] = verified
            event = recovery[i]
            # Recovery requires an observed descendant of the frozen peer target.
            if event and verified >= ranks[event["peerTarget"]]:
                event["seconds"] = end - start - event["start"]
                recovery[i] = None
        # Exclude all work already common at the first six-owner checkpoint.
        if baseline is None and None not in heights:
            baseline = min(heights)
    check(baseline is not None and finished is not None and finished >= end, "incomplete six-owner log")
    # Include the unobserved tail after each last successful reply.
    for i, stat in enumerate(stats):
        stat["maxReadGapSeconds"] = max(stat.get("maxReadGapSeconds", 0), finished - last_read[i])
        stat["lastConfirmed"] = chain[heights[i]]
        stat["lastObserved"] = last[i]["finalized"]["hash"]
        stat.update(coverage[i].finish(finished, ranks[stat["lastObserved"]], heights[i]))
    common = min(heights)
    live = [block(nodes[0], k) for k in chain[baseline:common + 1]]
    skipped = [[a["slot"] + 1, b["slot"] - 1] for a, b in zip(live, live[1:])
               if b["slot"] > a["slot"] + 1]
    return dict(anchor=live[0], common=live[-1], descendants=common - baseline,
                stoppedDescendants=len(chain) - 1 - baseline, skipped=skipped,
                skippedSlots=sum(b - a + 1 for a, b in skipped),
                offChain=len({k for n in nodes for k in n["history"] if k not in ranks}),
                owners=stats, resources=usage.report(stats), elapsed=finished - start, longestRoundSeconds=longest)


def stopped_nodes(base, rotating=False):
    """Only the stopped phase imports the storage and vote verifiers."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "storage"))
    from restart import agreement, compare, inspect, read_stopped

    nodes = []
    options = {"rotating": True} if rotating else {}
    closed = [(base / f"{i}.closed").exists() for i in OWNERS]
    check(not any(closed) or all(closed), "partial restart snapshot")
    # Bind each archive to its original directory before comparing owners.
    for i in OWNERS:
        directory = base / str(i)
        rows = read_stopped(directory)
        node = inspect(rows, "3", True, expected_genesis=bytes.fromhex(PIN), **options)
        check(node["position"] == i, "misplaced owner")
        node["catalogs"] = {}
        remember_catalog(node["catalogs"], node, rows)
        # inspect authenticates the complete RXGJ chain before indexing its targets.
        journal = [(0, PIN)] + sorted((int.from_bytes(k[4:], "little"), v[132:164].hex())
                                      for k, v in rows.items() if k.startswith(b"RXGJ") and len(k) == 12)
        node["journal"] = tuple(zip(*journal))
        # A full cold restart supplies a separate pre-restart store per owner.
        if closed[i]:
            prior = read_stopped(base / f"{i}.closed")
            old = inspect(prior, "3", True,
                          expected_genesis=bytes.fromhex(PIN), **options)
            compare(old, node)
            remember_catalog(node["catalogs"], old, prior)
            del prior
        nodes.append(node)
        del rows
    return nodes, agreement(nodes), all(closed)


def audit(base, log, rotating=False):
    """Report legacy synchronized or independent polls against stopped archives."""
    nodes, evidence, compared = stopped_nodes(base, rotating)
    # Only replay observations once the stopped chain is agreed.
    with log.open() as stream:
        report = reconcile(nodes, map(json.loads, stream), resource_lifetimes(base))
    # Measure archive sizes after all writers have exited.
    for i, stat in enumerate(report["owners"]):
        stat["archiveBytes"] = (base / str(i) / "node.sqlite").stat().st_size
    report["stopped"] = evidence
    report["comparedRestartSnapshots"] = compared
    return report


# Keep the verifier importable by the offline transcript tests.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    live = commands.add_parser("watch")
    live.add_argument("binary", type=Path)
    live.add_argument("--independent", action="store_true")
    stopped = commands.add_parser("audit")
    stopped.add_argument("--rotating", action="store_true")
    stopped.add_argument("--minimum", type=int)
    # Both phases refer to the same panel and evidence file.
    for command in (live, stopped):
        command.add_argument("base", type=Path)
        command.add_argument("log", type=Path)
    args = parser.parse_args()
    # Live sampling uses only the native SDK endpoint and process metadata.
    if args.action == "watch":
        # Independent tasks let healthy owners progress during a slow peer read.
        if args.independent:
            asyncio.run(watch_independent(args.binary, args.base, args.log, PIN, sample_owner, resources))
        # Default to six-way pinned rounds for bounded outage observations.
        else:
            asyncio.run(watch(args.binary, args.base, args.log))
    # Run the archive checks only after the controller shuts down.
    else:
        result = audit(args.base, args.log, args.rotating)
        print(json.dumps(result, indent=2))
        # Short diagnostic panels may report partial coverage without a target.
        if args.minimum is not None:
            check(result["descendants"] >= args.minimum > 0, "insufficient live descendants")
            check(result["common"]["hash"] == result["stopped"]["finalized"], "unobserved final tip")
            check(all(r["seconds"] is not None for s in result["owners"] for r in s["restarts"]),
                  "unconfirmed recovery")
