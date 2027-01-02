# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Opt-in synchronized first-page observations and stopped replay for Tiny."""

import argparse
import asyncio
from collections import Counter
from pathlib import Path
import time

from client import connect
from milestone import OWNERS, block, check, path, resources, stopped_nodes
from roster import EVENTS, ROSTER, VERSION, Timeline, encode, instant, lines, snapshot
from segment import capture, replay


def identity(view, pin, number):
    """Bind the SDK directory to one publication, round and process lifetime."""
    generation, pid = view["owners"][pin]
    return [pin, generation, pid, view["run"], view["seq"], number]


def advance(confirmed, sample, walk, stable):
    """Use exactly the same checkpoint admission rule during capture and replay."""
    # A roster change breaks the shared observation window for every pin.
    if not stable:
        return "roster"
    # Cleanup must finish strictly before the session deadline.
    if sample["exit"] >= sample["deadline"]:
        return "late"
    # A complete proof cannot excuse a failed session exit.
    if sample["cleanup"] != "ok":
        return sample["cleanup"]
    # Partial walks leave the last confirmed checkpoint intact.
    if walk.gap:
        return walk.gap
    check(walk.joined is not None, "missing proof")
    confirmed[tuple(sample["identity"][:4])] = walk.observed["finalized"]


async def watch(binary, base, log):
    """Read only the controller roster, ps and SDK. Write one complete round per line."""
    confirmed = {}
    number = 0
    with log.open("x") as stream:
        # The watcher can precede the controller in a fresh directory.
        while not (base / ROSTER).exists():
            await asyncio.sleep(.1)
        # Select a new complete roster for each gather.
        while True:
            view, start = snapshot(base)
            # Record closure separately so a truncated last round cannot look complete.
            if view["finished"]:
                print(encode(dict(version=VERSION, rounds=number, view=view, finished=start)), file=stream)
                return
            number += 1
            selected = [identity(view, i, number) for i in OWNERS if view["owners"][i]]
            usage = resources([key[2] for key in selected])
            sampled = time.monotonic()

            def session(pin):
                """Use original pin order regardless of restart order."""
                return connect(binary, base / str(pin))

            results = await asyncio.gather(*(capture(session, key, confirmed.get(tuple(key[:4])))
                                             for key in selected), return_exceptions=True)
            after, end = snapshot(base)
            samples = [None] * 6
            # A protocol failure invalidates the transcript. Drain all sessions first.
            for result in results:
                # Unexpected exceptions must prevent a successful terminal record.
                if isinstance(result, BaseException):
                    raise result
                sample, walk = result
                samples[sample["identity"][0]] = sample
                advance(confirmed, sample, walk, encode(view) == encode(after))
            row = dict(version=VERSION, number=number, before=view, after=after, start=start,
                       sampled=sampled, end=end, usage=usage, samples=samples)
            print(encode(row), file=stream, flush=True)
            check(all(not s or s["cleanup"] != "invalid" for s in samples), "invalid SDK session")
            await asyncio.sleep(1)


def account(usage, owners, stable, counters, stats):
    """Measure deltas only within one unrecycled PID. Exclude boundary readings."""
    check(type(usage) is dict and usage.keys() <= {str(pid) for _, pid in filter(None, owners)}, "PID set")
    # Attribute each reading to its original owner position.
    for pin, owner in enumerate(owners):
        # No stable PID binding exists for an absent or changing roster.
        if not owner or not stable:
            continue
        pid = owner[1]
        reading = usage.get(str(pid))
        # Count sampling losses without manufacturing a CPU baseline.
        if reading is None:
            stats[pin]["missingUsage"] += 1
            continue
        cpu, rss = reading["cpu"], reading["rss"]
        check(instant(cpu) and type(rss) is int and rss > 0, "resource reading")
        previous = counters.get(pid, cpu)
        check(previous <= cpu, "CPU rollback")
        stats[pin]["sampledCPUSeconds"] += cpu - previous
        counters[pid] = cpu
        stats[pin]["peakResidentKiB"] = max(stats[pin]["peakResidentKiB"], rss)


def reconcile(nodes, rows, timeline):
    """Rebuild evidence without trusting a recorded success flag or saved cursor."""
    chain = path(nodes[0])
    ranks = {k: i for i, k in enumerate(chain)}
    confirmed, counters, recovered = {}, {}, {}
    last = [None] * 6
    origin = end = timeline.events[0]["after"]
    prior = [origin] * 6
    stats = [dict(gaps=Counter(), verified=0, catalogued=0, attempts=Counter(), missingUsage=0,
                  sampledCPUSeconds=0, peakResidentKiB=0, maxGapSeconds=0) for _ in OWNERS]
    finished = anchor = common = None
    rounds = unanimous = boundary = 0
    latest = None
    # Reconstruct every checkpoint in transcript order.
    for row in rows:
        check(finished is None and row["version"] == VERSION, "log order")
        # The terminal snapshot closes the unsampled tail.
        if "finished" in row:
            # Only a final snapshot with every child closed can terminate a log.
            finished = row["finished"]
            timeline.verify(row["view"], finished)
            check(row["view"]["finished"] and finished >= end and
                  encode(row) == encode(dict(version=VERSION, rounds=rounds, view=row["view"],
                                             finished=finished)), "terminal")
            continue
        rounds += 1
        check(set(row) == {"version", "number", "before", "after", "start", "end", "sampled",
                           "usage", "samples"} and type(row["number"]) is int and row["number"] == rounds,
              "round sequence")
        view, after = row["before"], row["after"]
        start, sampled = row["start"], row["sampled"]
        timeline.verify(view, start)
        timeline.verify(after, row["end"])
        check(not view["finished"] and instant(sampled) and end <= start <= sampled <= row["end"]
              and view["seq"] <= after["seq"], "round clock")
        end = row["end"]
        stable = view == after
        boundary += int(not stable)
        account(row["usage"], view["owners"], stable, counters, stats)
        tips = []
        check(type(row["samples"]) is list and len(row["samples"]) == 6, "panel")
        # Validate every pin even if another owner already missed the round.
        for pin, sample in enumerate(row["samples"]):
            stat = stats[pin]
            # An absent position must have no session attributed to it.
            if view["owners"][pin] is None:
                check(sample is None, "offline sample")
                stat["gaps"]["offline"] += 1
                continue
            key = identity(view, pin, rounds)
            pid = key[2]
            walk, last[pin] = replay(sample, key, confirmed.get(tuple(key[:4])), last[pin],
                                     nodes[pin], ranks, sampled, end)
            # Even discarded rounds contribute their returned metadata and tool counts.
            stat["attempts"].update(call["tool"] for call in sample["calls"])
            gap = advance(confirmed, sample, walk, stable)
            # Keep failure counts separate from successful proof intervals.
            if gap:
                stat["gaps"][gap] += 1
                continue
            life = timeline.actors[pid]
            check(life["ready"] <= sample["entry"] <= sample["exit"] < life["withdraw"], "PID lifetime")
            stat["verified"] += 1
            stat["catalogued"] += int(int(walk.observed["revision"]) in nodes[pin]["catalogs"])
            # Measure the first page independently from the later join and cleanup.
            stat["maxGapSeconds"] = max(stat["maxGapSeconds"], walk.window[1] - prior[pin])
            prior[pin] = walk.window[1]
            recovered.setdefault(pid, walk.joined - life["ready"])
            # Only eligible first pages can participate in agreement.
            if walk.observed["eligible"]:
                tips.append(walk.observed["finalized"]["hash"])
        # Never combine replies from different rounds into a unanimous observation.
        if len(tips) == 6 and len(set(tips)) == 1:
            unanimous += 1
            common = ranks[tips[0]]
            latest = [g for g, pid in view["owners"]]
            # Freeze the initial common height so repeats never add distance.
            if anchor is None:
                anchor = common
    check(finished is not None and anchor is not None, "incomplete synchronized evidence")
    # Include the final interval without a new verified first page.
    for pin, stat in enumerate(stats):
        stat["maxGapSeconds"] = max(stat["maxGapSeconds"], finished - prior[pin])
    live = [block(nodes[0], k) for k in chain[anchor:common+1]]
    skipped = [[a["slot"]+1, b["slot"]-1] for a, b in zip(live, live[1:]) if b["slot"] > a["slot"]+1]
    return dict(version=VERSION, rounds=rounds, boundary=boundary, unanimous=unanimous,
                finalGenerations=latest == timeline.generations,
                anchor=live[0], common=live[-1], descendants=common-anchor, skipped=skipped,
                skippedSlots=sum(b-a+1 for a, b in skipped), owners=stats, elapsed=finished-origin,
                readyToFirstJoinSeconds={str(pid): recovered.get(pid) for pid in timeline.actors})


def audit(base, log, rotating, minimum):
    """Require controller closure before opening any stopped archive."""
    with (base / EVENTS).open() as stream:
        timeline = Timeline(lines(stream))
    view, now = snapshot(base)
    timeline.verify(view, now)
    check(view["finished"], "controller still active")
    nodes, evidence, compared = stopped_nodes(base, rotating)
    with log.open() as stream:
        report = reconcile(nodes, lines(stream), timeline)
    # A requested milestone requires the actual stopped tip and every generation.
    if minimum is not None:
        check(report["finalGenerations"] and 0 <= minimum <= report["descendants"] and report["common"]["hash"] == nodes[0]["finalized"]
              and None not in report["readyToFirstJoinSeconds"].values(), "milestone missed")
    return dict(report, stopped=evidence, comparedRestartSnapshots=compared)


def main():
    """Keep the original milestone command and its fixtures independent."""
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    live = modes.add_parser("watch")
    live.add_argument("binary", type=Path)
    stopped = modes.add_parser("audit")
    stopped.add_argument("--rotating", action="store_true")
    stopped.add_argument("--minimum", type=int)
    # Both phases must refer to the same controller files and transcript.
    for mode in (live, stopped):
        mode.add_argument("base", type=Path)
        mode.add_argument("log", type=Path)
    args = parser.parse_args()
    # The observer can run while the controller owns the stores.
    if args.command == "watch":
        asyncio.run(watch(args.binary, args.base, args.log))
    # Only the stopped command imports the archive verifiers.
    else:
        print(encode(audit(args.base, args.log, args.rotating, args.minimum)))


# Keep argument parsing out of imported replay helpers.
if __name__ == "__main__":
    main()
