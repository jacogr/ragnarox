# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure SDK reply coverage independently of ancestry verification."""


class Coverage:
    """Track one owner's observed heads and verified prefix at sample boundaries."""

    def __init__(self):
        """Begin without an authenticated baseline or an inferred head."""
        self.last = None
        self.pending = None
        self.stats = dict(headsReads=0, maxHeadsGapSeconds=0, maxLagBlocks=0,
                          maxLagSeconds=0, unanchoredReads=0, tools={},
                          missingHeads={}, incompleteSnapshots={})

    def timings(self, sample, start, end):
        """Bind each monotonic interval to a returned reply or a final interrupted call."""
        calls = sample["calls"]
        replies = int("heads" in sample) + len(sample["pages"])
        # A session can fail before its first request or during cleanup after the last.
        if len(calls) != replies and not ("gap" in sample and len(calls) == replies + 1):
            raise ValueError("tool count")
        previous = start
        # Calls within one session are sequential, including the failed tail.
        for index, call in enumerate(calls):
            tool = "heads" if index == 0 else "ancestry"
            # A failed request never accounts for a returned page.
            if call["tool"] != tool or call["returned"] is not (index < replies):
                raise ValueError("tool order or outcome")
            # Reject intervals outside the enclosing observation window.
            if not previous <= call["start"] <= call["end"] <= end:
                raise ValueError("tool interval")
            previous = call["end"]
            stats = self.stats["tools"].setdefault(tool, dict(attempts=0, returned=0, maxSeconds=0))
            stats["attempts"] += 1
            stats["returned"] += int(call["returned"])
            stats["maxSeconds"] = max(stats["maxSeconds"], call["end"] - call["start"])

    def observe(self, sample, start, end, observed, verified):
        """Count validated heads even when the pinned ancestry request was stale."""
        # Historical transcripts have round bounds only.
        if "calls" in sample:
            self.timings(sample, start, end)
        # Separate failures before heads from incomplete pinned snapshots.
        if "gap" in sample:
            errors = self.stats["missingHeads" if observed is None else "incompleteSnapshots"]
            reason = sample["gap"]
            errors[reason] = errors.get(reason, 0) + 1
        # Include the time to first heads in the coverage bound.
        if self.last is None:
            self.last = start
        # Missing heads provide no new evidence about the local gap.
        if observed is None:
            return
        stats = self.stats
        when = sample["calls"][0]["end"] if "calls" in sample else end
        stats["headsReads"] += 1
        stats["maxHeadsGapSeconds"] = max(stats["maxHeadsGapSeconds"],
                                           when - self.last)
        self.last = when
        # Until the first verified checkpoint there is no measurable block distance.
        if verified is None:
            stats["unanchoredReads"] += 1
            return
        lag = observed - verified
        stats["maxLagBlocks"] = max(stats["maxLagBlocks"], lag)
        # Time only an observed backlog that survived the end of the sample.
        if lag and self.pending is None:
            self.pending = end
        # A completed join closes the interval even if it includes multiple advances.
        if not lag and self.pending is not None:
            stats["maxLagSeconds"] = max(stats["maxLagSeconds"], end - self.pending)
            self.pending = None

    def finish(self, finished, observed, verified):
        """Include the unsampled tail and expose any unresolved block distance."""
        stats = self.stats
        stats["maxHeadsGapSeconds"] = max(stats["maxHeadsGapSeconds"], finished - self.last)
        stats["lagBlocks"] = observed - verified
        # An unresolved gap gives only a lower bound through the finish marker.
        if self.pending is not None:
            stats["maxLagSeconds"] = max(stats["maxLagSeconds"], finished - self.pending)
        return stats


class ResourceUsage:
    """Keep process counters separate from synchronized six-owner deltas."""

    def __init__(self, lifetimes=None):
        """Track one cumulative reading per PID and two endpoints per lifetime."""
        self.lifetimes = lifetimes or {}
        self.current = {}
        self.owner = {}
        self.ambiguous = set()
        self.latest = {}
        self.peaks = {}
        self.counts = [dict(valid=0, missing=0, invalid=0, outside=0, offline=0) for _ in range(6)]
        self.windows = {phase: dict(samples=0, excluded=0) for phase in self.lifetimes}
        self.bindings = {}
        # A PID present in two lifetime manifests cannot identify a single process.
        for ids, launch, _, closed in self.lifetimes.values():
            # Bind each position to the process launched for that owner.
            for i, pid in enumerate(ids):
                # Count a repeated number as ambiguous even before the first sample.
                if pid in self.bindings:
                    self.ambiguous.add(pid)
                self.bindings[pid] = (i, launch, closed)

    def reading(self, row, i, pid):
        """Ignore unavailable ps records without replacing the last good counter."""
        counts = self.counts[i]
        # An offline marker breaks process continuity, even for the same number.
        if pid is None:
            self.current.pop(i, None)
            counts["offline"] += 1
            return None
        # A returning PID may now refer to another process.
        if pid in self.owner and (self.owner[pid] != i or self.current.get(i) != pid):
            self.ambiguous.add(pid)
        self.owner[pid] = i
        self.current[i] = pid
        # The ps call precedes SDK replies, which may finish after shutdown.
        if self.lifetimes:
            owner, launch, closed = self.bindings.get(pid, (None, 0, 0))
            # Discard stale manifest entries and readings attributed to another owner.
            if owner != i or not launch <= row["start"] < closed:
                counts["outside"] += 1
                return None
        record = row["usage"].get(str(pid))
        # ps can miss a published PID during shutdown.
        if record is None:
            counts["missing"] += 1
            return None
        cpu, rss = record.get("cpu"), record.get("rss")
        # A new process can have zero CPU. A zero resident set can mark exit.
        if not (type(cpu) in (float, int) and 0 <= cpu < float("inf") and type(rss) is int and rss > 0):
            counts["invalid"] += 1
            return None
        # Never bridge a reset or combine distinct processes under one PID.
        if cpu < self.latest.get(pid, 0):
            self.ambiguous.add(pid)
        # Keep counting invalid readings after a reset without updating the peak.
        if pid in self.ambiguous:
            counts["invalid"] += 1
            return None
        counts["valid"] += 1
        self.latest[pid] = cpu
        self.peaks[pid] = max(self.peaks.get(pid, 0), rss)
        return cpu

    def observe(self, row, owner):
        """Only simultaneous complete rounds can supply comparison endpoints."""
        ids = tuple(sample["pid"] for sample in row["samples"])
        values = [self.reading(row, i, pid) for i, pid in enumerate(ids, owner)]
        # Only the matching cohort can contribute a simultaneous round.
        for phase, (expected, launch, stop, _) in self.lifetimes.items():
            # Skip independent polls and rounds from another generation.
            if ids != expected:
                continue
            window = self.windows[phase]
            # Reject incomplete readings and rounds straddling shutdown.
            if None in values or not launch <= row["start"] <= row["end"] < stop:
                window["excluded"] += 1
                continue
            window.setdefault("first", (row["start"], sum(values)))
            window["last"] = (row["start"], sum(values))
            window["samples"] += 1

    def report(self, stats):
        """Publish sampled cumulative CPU separately from like-for-like windows."""
        # Preserve observation counts even for an excluded lifetime.
        for stat, counts in zip(stats, self.counts):
            stat["resourceSamples"] = counts
        # Exclude even earlier readings when later evidence makes identity uncertain.
        for pid, cpu in self.latest.items():
            # Publish counters only when a single process owns the entire series.
            if pid not in self.ambiguous:
                stat = stats[self.owner[pid]]
                stat["cpu"][str(pid)] = cpu
                stat["rssKiB"] = max(stat["rssKiB"], self.peaks[pid])
        windows = {}
        # Each restart opens an independent comparison interval.
        for phase, window in self.windows.items():
            ids = self.lifetimes[phase][0]
            result = windows[phase] = dict(samples=window["samples"], excluded=window["excluded"],
                                           sampledCpuSeconds=None, cpuSeconds=None)
            # Do not publish a partial sum as a six-process total.
            if self.ambiguous.intersection(ids) or not set(ids).issubset(self.latest):
                continue
            result["sampledCpuSeconds"] = sum(self.latest[pid] for pid in ids)
            # One reading gives a cumulative counter but no comparable interval.
            if window["samples"] < 2:
                continue
            start, before = window["first"]
            end, after = window["last"]
            # Equal timestamps cannot establish an elapsed interval.
            if end > start:
                result.update(start=start, end=end, seconds=end - start, cpuSeconds=after - before)
        return dict(ambiguousPids=sorted(self.ambiguous), windows=windows)
