#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reduce a complete six-order cycle with nearest ranks and within-round ratios."""

from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import sys

from comparison import ARMS, MANIFEST, bind_file, require
from incremental import sweep


def distribution(values):
    """Report unrounded totals and nearest-rank tails in raw nanoseconds."""
    ordered = sorted(values)
    ranks = {f"p{q}": ordered[(q*len(values)+99)//100-1] for q in (50, 95, 99)}
    return dict(ranks, total=sum(values), maximum=ordered[-1])


def summarize(rows, clock):
    """Use a single wall or CPU dimension for all included phase boundaries."""
    metrics = {}
    groups = {"all": [], "first": [], "steady": []}
    elapsed, finish = [], []
    # Include every gap between acknowledgments and the checked finish.
    for row in rows:
        phase = row["ingest"]
        samples = phase["samples"]
        groups["all"].extend(samples)
        groups["first"].append(samples[0])
        groups["steady"].extend(samples[1:])
        elapsed.append(phase["end"][clock]-phase["start"][clock])
        finish.append(phase["end"][clock]-phase["closing"][clock])
    require(len(groups["all"]) == 1000 and len(groups["first"]) == 8, "wrong panel size")
    metrics["ingest"] = distribution(elapsed)
    metrics["finish"] = distribution(finish)
    # A caller-visible sample spans both witness barriers.
    for group, samples in groups.items():
        # Report constituent intervals separately, without subtracting inferred overhead.
        for label, start, end in (("intent", 0, 1), ("engine", 1, 2), ("floor", 2, 3), ("ack", 0, 3)):
            metrics[group+"_"+label] = distribution([s[end][clock]-s[start][clock] for s in samples])
    # Full recovery and ordinary first use have independent starts.
    for name in ("ordinary", "full"):
        # Separate admission, first usable view and checked close.
        for field in ("ready", "usable", "end"):
            metrics[name+"_"+field] = distribution([r[name][field][clock]-r[name]["start"][clock] for r in rows])
    return metrics


def arm_summary(rows):
    """Keep process write attribution distinct from logical file lengths."""
    samples = [s for row in rows for s in row["ingest"]["samples"]]
    require(all(s[5] == 1 for s in samples), "wrong physical count")
    totals = {k: sum(row[k] for row in rows) for k in ("store", "witness", "anchor", "checkpoints")}
    totals.update(restores=sum(s[4] for s in samples), initial_reads=sum(s[7] for s in samples),
                  path_reads=sum(s[4]+s[7] for s in samples), writes=len(samples),
                  intent_bytes=sum(s[6] for s in samples), floor_bytes=636*len(samples))
    # A missing sample makes the entire process-write total unavailable.
    for name in ("ingest", "ordinary", "full"):
        values = [r[name]["written"] for r in rows]
        totals[name+"_written"] = None if None in values else sum(values)
        totals[name+"_peak_rss"] = max(r[name]["rss"] for r in rows)
    return dict(totals=totals, wall=summarize(rows, 0), cpu=summarize(rows, 1))


def report(folder):
    """Pair only complete arm totals within the same order round."""
    chain = sha256()
    raw = (folder / "plan.json").read_bytes()
    bind_file(chain, "plan.json", raw)
    plan = json.loads(raw)
    require(plan["measure"] and plan["level"] == "3" and plan["manifest"] == MANIFEST and
            plan["families"] == sorted(sweep.FAMILIES) and plan["binary"] == sha256((folder / "bridge.so").read_bytes()).hexdigest()
            and plan["orders"] == list(map(list, permutations(ARMS))), "incomplete plan")
    rounds = []
    # Preserve all orders and ratios, including slow rounds.
    for i, order in enumerate(plan["orders"]):
        arms = {}
        # The same family set must occur once per adapter.
        for arm in order:
            rows = []
            # Verify individual family sizes before aggregating equal-length histories.
            for name in plan["families"]:
                filename = f"{i}-{arm}-{name}.json"
                raw = (folder / filename).read_bytes()
                bind_file(chain, filename, raw)
                row = json.loads(raw)
                require(len(row["ingest"]["samples"]) == sweep.FAMILIES[name][0], "family count")
                rows.append(row)
            arms[arm] = arm_summary(rows)
        ratios = {}
        # Divide corresponding unrounded samples, keeping missing denominators visible.
        for left, right in (("session", "sqlite"), ("session", "resident"), ("resident", "sqlite")):
            pair = {}
            # Totals include checked finish, while latency tails describe individual operations.
            for clock in ("wall", "cpu"):
                pair[clock] = {k: {field: value / divisor if (divisor := arms[right][clock][k][field]) else None
                                   for field, value in dist.items()} for k, dist in arms[left][clock].items()}
            ratios[left+"/"+right] = pair
        rounds.append(dict(order=order, arms=arms, ratios=ratios))
    require(chain.hexdigest() == (folder / "complete").read_text(), "altered plan or samples")
    return rounds


# Consume only an explicitly selected result directory.
if __name__ == "__main__":
    print(json.dumps(report(Path(sys.argv[1])), indent=2))
