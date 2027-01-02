# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Controller evidence for the opt-in synchronized Tiny observer."""

from contextlib import contextmanager
import fcntl
import json
import math
from pathlib import Path
import time
import uuid

from milestone import OWNERS, check

VERSION = "sync-page-v1"
ROSTER = VERSION + ".json"
EVENTS = VERSION + ".jsonl"


def encode(value):
    """Keep JSON number types distinct in comparisons, including bool and int."""
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def decode(raw):
    """Never let the last occurrence of a repeated key overwrite evidence."""
    def unique(items):
        """Check each object, including objects inside response arrays."""
        result = dict(items)
        check(len(result) == len(items), "duplicate key")
        return result

    value = json.loads(raw, object_pairs_hook=unique)
    encode(value)  # Reject non-finite numbers, including overflowing exponents.
    return value


def lines(stream):
    """Reject interrupted writes and bound memory per recorded round."""
    # Require newline termination even on the last controller record.
    while raw := stream.readline(16 << 20):
        check(raw.endswith("\n"), "oversized or truncated line")
        yield decode(raw)


def instant(value):
    """Accept only finite monotonic timestamps."""
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


@contextmanager
def locked(stream, mode):
    """Readers cannot straddle the snapshot replacement and its event append."""
    fcntl.flock(stream, mode)
    try:
        yield
    # Release the reader or writer lock even after a malformed snapshot.
    finally:
        fcntl.flock(stream, fcntl.LOCK_UN)


def snapshot(base):
    """Timestamp an atomic six-position selection on the controller clock."""
    with (base / EVENTS).open() as stream, locked(stream, fcntl.LOCK_SH):
        value = decode((base / ROSTER).read_text())
        return value, time.monotonic()


class Publisher:
    """Single controller writer. Never start, signal or wait for a process here."""

    def __init__(self, base):
        """Reserve a fresh run before any child can be advertised."""
        self.base = Path(base)
        self.run = uuid.uuid4().hex
        self.seq = 0
        self.owners = [None] * 6
        self.generation = [0] * 6
        with (self.base / EVENTS).open("x"):
            check(not (self.base / ROSTER).exists(), "old roster")
        self.mark("start")

    def mark(self, event, pin=None, pid=None, status=None):
        """Append even failed outcomes. Only ready and withdraw change assignment."""
        with (self.base / EVENTS).open("a") as out, locked(out, fcntl.LOCK_EX):
            before = time.monotonic()
            self.seq += 1
            # The generation is assigned at spawn, before any readiness attempt.
            if event == "spawn":
                self.generation[pin] += 1
            generation = self.generation[pin] if pin is not None else None
            # A spawn alone gives no authority to sample.
            if event == "ready":
                self.owners[pin] = [generation, pid]
            # Remove the assignment before the controller sends its signal.
            elif event == "withdraw":
                self.owners[pin] = None
            value = dict(version=VERSION, run=self.run, seq=self.seq, owners=self.owners, finished=event == "finish")
            tmp = self.base / (ROSTER + ".tmp")
            with tmp.open("x") as stream:
                stream.write(encode(value))
            tmp.replace(self.base / ROSTER)
            print(encode(dict(snapshot=value, event=event, pin=pin, generation=generation, pid=pid,
                              status=status, before=before, after=time.monotonic())), file=out, flush=True)


class Timeline:
    """Reconstruct generation bindings solely from the controller's ordered events."""

    def __init__(self, records):
        """Require complete lifetimes and retain every publication bracket."""
        self.events = []
        self.actors = {}
        self.current = [None] * 6
        self.generations = [0] * 6
        self.ready = [None] * 6
        self.run = None
        # Process every event, including transitions between watcher samples.
        for record in records:
            self.append(record)
        check(self.events and self.events[-1]["event"] == "finish" and all(self.generations), "incomplete lifetime")

    def append(self, record):
        """Resolve the only legal next transition before comparing published state."""
        event, view = record["event"], record["snapshot"]
        before, after = record["before"], record["after"]
        check(instant(before) and instant(after) and before <= after, "controller clock")
        # Publication brackets cannot overlap or follow closure.
        if self.events:
            last = self.events[-1]
            check(last["event"] != "finish" and last["after"] <= before, "controller order")
        # The initial publication establishes the run identity.
        else:
            check(event == "start", "controller start")
            self.run = view["run"]
            check(uuid.UUID(hex=self.run).hex == self.run, "run ID")
        pin, pid, status = record["pin"], record["pid"], record["status"]
        # Run boundaries require a completely vacant panel.
        if event in ("start", "finish"):
            check((event == "start") == (not self.events) and not any(self.current), "controller boundary")
            check(pin is pid is status is record["generation"] is None, "controller identity")
        # Each process transition must identify one original position.
        else:
            check(type(pin) is int and pin in OWNERS and type(pid) is int and pid > 0, "identity")
            # Recycled numbers would make historical resource samples ambiguous.
            if event == "spawn":
                check(self.current[pin] is None and pid not in self.actors, "reused PID")
                self.current[pin] = pid
                self.generations[pin] += 1
                self.actors[pid] = {}
            check(self.current[pin] == pid and type(record["generation"]) is int and
                  record["generation"] == self.generations[pin], "stale generation")
            life = self.actors[pid]
            order = ("spawn", "ready", "withdraw", "signal", "reap", "closed")
            check(len(life) < len(order) and order[len(life)] == event, "lifecycle order")
            life[event] = before
            # Failed shutdown records remain available but cannot certify a run.
            expected = {"signal": 15, "reap": 0, "closed": True}.get(event)
            check(encode(status) == encode(expected), "controller outcome")
            # Only acknowledged readiness opens a sampling interval.
            if event == "ready":
                self.ready[pin] = [record["generation"], pid]
            # Withdrawal ends sampling while the process still occupies the pin.
            elif event == "withdraw":
                self.ready[pin] = None
            # Only verified closure permits the next generation to take the pin.
            elif event == "closed":
                self.current[pin] = None
        expected = dict(version=VERSION, run=self.run, seq=len(self.events)+1,
                        owners=self.ready, finished=event == "finish")
        check(encode(view) == encode(expected), "roster mismatch")
        self.events.append(record)

    def verify(self, view, when):
        """A read must fall after this publication and before its successor."""
        seq = view["seq"]
        check(type(seq) is int and 1 <= seq <= len(self.events) and instant(when), "snapshot index")
        item = self.events[seq-1]
        check(encode(view) == encode(item["snapshot"]) and item["after"] <= when, "snapshot mismatch")
        # The next publication bounds the lifetime of this exact snapshot.
        if seq < len(self.events):
            check(when <= self.events[seq]["before"], "stale snapshot")
