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
