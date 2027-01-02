# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""One locator and a fresh, internally pinned ancestry walk on one SDK session."""

import asyncio
import time

from milestone import PIN, block, check, disconnected, validate_heads
from roster import decode, encode, instant

HEADS = {"genesis", "source", "revision", "eligible", "best", "finalized"}
SECONDS = 5
TRANSPORT = {"timeout", "disconnected"}


def header(value):
    """Reject type aliases even where Python compares equal, such as True and 1."""
    check(set(value) == {"hash", "slot", "parent", "posteriorRoot"} and
          type(value["slot"]) is int and 0 <= value["slot"] < 2**32, "header")


class Segment:
    """Derive every selector from returned bytes and a previously verified checkpoint."""

    def __init__(self, previous):
        """A new generation always walks to genesis, even after a cold reopen."""
        self.previous = previous
        self.locator = self.observed = self.window = self.joined = self.gap = None
        self.next = ("heads", {})

    def accept(self, call):
        """Consume exactly one attempt. A failed tail cannot be continued."""
        tool, args = self.next
        check(tool == call["tool"] and encode(args) == encode(call["args"]), "selector")
        self.next = None
        # A transport interruption has no SDK response.
        if "failure" in call:
            check(call["failure"] in TRANSPORT and "reply" not in call, "transport failure")
            self.gap = call["failure"]
            return
        reply = call["reply"]
        check(encode(decode(call["text"])) == encode(reply) and
              call["error"] is ("error" in reply), "SDK representations")
        # Only explicit transient tool failures can end a valid partial proof.
        if call["error"]:
            self.gap = reply["error"]
            check(set(reply) == {"error"} and (self.gap in ("busy", "unavailable", "stale") or
                  tool == "ancestry" and self.gap == "unknown_or_pruned"), "tool error")
            return
        heads = {key: reply[key] for key in HEADS}
        header(heads["best"])
        header(heads["finalized"])
        check(heads["genesis"] == PIN and heads["source"] == "local" and
              type(heads["eligible"]) is bool, "source")
        revision = heads["revision"]
        check(type(revision) is str and str(int(revision)) == revision and 0 < int(revision) < 2**64,
              "revision")
        # Even a repeated tip needs a fresh depth-one proof from this session.
        if tool == "heads":
            # Never grant credit to the locator, including at a repeated tip.
            check(set(reply) == HEADS, "locator fields")
            self.locator = heads
            target = heads["finalized"]
            self.ceiling = target["slot"] + 1
            self.next = ("ancestry", dict(hash=target["hash"], depth=1 if target == self.previous else 16))
            return heads

        check(set(reply) == HEADS | {"blocks", "more"} and type(reply["more"]) is bool, "page fields")
        blocks = reply["blocks"]
        check(type(blocks) is list and 1 <= len(blocks) <= args["depth"], "page size")
        # Even a moved target must return the old, explicitly requested path.
        key = args["hash"]
        joined = False
        # Follow every returned edge, including the suffix after the checkpoint.
        for value in blocks:
            header(value)
            check(value["hash"] == key and value["slot"] < self.ceiling, "ancestry descent")
            self.ceiling, key = value["slot"], value["parent"]
            # A join requires the checkpoint itself, even at a page boundary.
            target = self.previous["hash"] if self.previous else PIN
            # Matching a hash cannot excuse a different checkpoint header.
            if value["hash"] == target:
                check(not self.previous or self.previous == value, "checkpoint header")
                joined = True
        more = blocks[-1]["hash"] != PIN
        check(reply["more"] == more and (not more or len(blocks) == args["depth"]), "continuation")
        # The first page establishes the metadata for the entire walk.
        if self.observed is None:
            check(int(revision) >= int(self.locator["revision"]) and
                  (revision != self.locator["revision"] or heads == self.locator), "locator revision")
            # One transaction supplies the metadata, the proof and its own time window.
            check(blocks[0] == self.locator["finalized"], "locator identity")
            # A moved final invalidates the proof even if the old hash still exists.
            if heads["finalized"] != self.locator["finalized"]:
                self.gap = "moved"
                return heads
            self.observed = heads
            self.window = (call["start"], call["end"])
        # Later pages must belong to the same pinned revision.
        else:
            check(heads == self.observed, "continuation metadata")
        # Record the completion time separately from the observation interval.
        if joined:
            self.joined = call["end"]
        # Continue only while an older checkpoint can still be reached.
        else:
            check(more and (not self.previous or self.ceiling > self.previous["slot"]), "missing join")
            self.next = ("ancestry", dict(hash=key, depth=16, revision=heads["revision"]))
        return heads


def reason(error):
    """The SDK may wrap one transport exception during session cleanup."""
    # Only unwrap an unambiguous single failure from the SDK task group.
    while isinstance(error, ExceptionGroup) and len(error.exceptions) == 1:
        error = error.exceptions[0]
    # A closed transport can interrupt a healthy protocol exchange.
    if disconnected(error):
        return "disconnected"
    # Cancellation during a tool can precede the enclosing timeout exception.
    if isinstance(error, (TimeoutError, asyncio.CancelledError)):
        return "timeout"
    raise error


async def capture(connect, identity, previous):
    """Keep the original five seconds for entry, initialization, all tools and cleanup."""
    walk = Segment(previous)
    entry = time.monotonic()
    sample = dict(identity=identity, entry=entry, deadline=entry+SECONDS, initialized=None, calls=[], cleanup="ok")
    size = 0
    try:
        async with asyncio.timeout_at(asyncio.get_running_loop().time() + max(0, sample["deadline"]-time.monotonic())):
            # A delayed task cannot begin an already expired handshake.
            if time.monotonic() >= sample["deadline"]:
                raise TimeoutError()
            async with connect(identity[0]) as client:
                sample["initialized"] = time.monotonic()
                # No in-session retry. Each continuation descends at least one slot.
                while walk.next:
                    tool, args = walk.next
                    start = time.monotonic()
                    # Never start another request after exhausting the shared budget.
                    if start >= sample["deadline"]:
                        raise TimeoutError()
                    call = dict(tool=tool, args=args, start=start)
                    sample["calls"].append(call)
                    try:
                        result = await client.call_tool("chain_" + tool, args)
                    # Preserve the interrupted attempt before the SDK drains the session.
                    except (Exception, asyncio.CancelledError) as error:
                        call.update(end=time.monotonic(), failure=reason(error))
                        raise
                    call.update(end=time.monotonic(), reply=result.structuredContent, error=result.isError)
                    check(len(result.content) == 1 and result.content[0].type == "text", "SDK content")
                    call["text"] = result.content[0].text
                    size += len(encode(call))
                    # Never serialize an oversized response into the shared round.
                    if size > 2 << 20:
                        sample["calls"][-1] = dict(tool=tool, args=args, start=start,
                                                   end=call["end"], failure="oversized")
                        raise ValueError("session size")
                    walk.accept(call)
    # Separate expected transport gaps from protocol violations.
    except Exception as error:
        # Keep the failed round for diagnosis, but never continue after a protocol violation.
        try:
            sample["cleanup"] = reason(error)
        # A malformed reply must stop the watcher after recording the round.
        except Exception:
            sample["cleanup"] = "invalid"
    sample["exit"] = time.monotonic()
    return sample, walk


def replay(sample, identity, previous, last, node, ranks, start, end):
    """Validate successful replies in order, even during an ultimately abandoned walk."""
    check(set(sample) == {"identity", "entry", "deadline", "initialized", "calls", "cleanup", "exit"}
          and encode(sample["identity"]) == encode(identity), "session")
    entry, deadline, initialized, exit_time = (sample[k] for k in ("entry", "deadline", "initialized", "exit"))
    check(all(instant(v) for v in (entry, deadline, exit_time)) and
          start <= entry <= exit_time <= end and deadline == entry+SECONDS, "session window")
    check(sample["cleanup"] in TRANSPORT | {"ok"}, "cleanup")
    calls = sample["calls"]
    check(type(calls) is list and len(encode(calls)) <= (2 << 20)+len(calls)+1, "attempts")
    # No calls may precede successful SDK initialization.
    if initialized is None:
        check(not calls and sample["cleanup"] != "ok", "missing initialization")
    # Bind the handshake to the enclosing session interval.
    else:
        check(instant(initialized) and entry <= initialized <= exit_time, "handshake")
    prior = initialized
    walk = Segment(previous)
    # Reconstruct selectors from prior replies rather than trusting recorded arguments.
    for call in calls:
        base = {"start", "end", "args", "tool"}
        fields = {"failure"} if "failure" in call else {"text", "reply", "error"}
        check(walk.next and set(call) == base | fields, "attempt order")
        check(instant(call["start"]) and instant(call["end"]) and
              prior <= call["start"] <= call["end"] <= exit_time and call["start"] < deadline, "call interval")
        prior = call["end"]
        heads = walk.accept(call)
        # Errors carry no heads metadata to validate against storage.
        if heads is None:
            continue
        # A new page may have a newer best or eligibility bit, never an older revision.
        validate_heads(node, ranks, heads, last)
        last = heads
        # A returned page must match even when a later request failed.
        if call["tool"] == "ancestry":
            # Check each commitment, including any blocks after the join.
            for value in call["reply"]["blocks"]:
                check(value["hash"] in ranks and value == block(node, value["hash"]), "stopped ancestry")
    # Once connected, each required tool must have an attempt unless time ran out.
    if initialized is not None and walk.next:
        check(sample["cleanup"] == "timeout" and exit_time >= deadline, "incomplete session")
    # An interrupted request must also be visible in the session outcome.
    if calls and "failure" in calls[-1]:
        check(sample["cleanup"] != "ok", "missing transport outcome")
    return walk, last
