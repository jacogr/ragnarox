# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise authenticated CE 128 deferral in temporary proof-only Tiny copies."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import struct
import tempfile
import time

from cold import isolated, snapshot
from panel import ROOT, compare, layout, owner, ready, require, until

RECORD = struct.Struct("=QQQ32s32s")
HELLO, BUSY, HELD, RETIRED, PAGE, ANNOUNCE, FETCH = range(1, 8)


def trace(runtime, index, keys, live=False):
    """Match complete native events to the public keys in this run's layout."""
    data = (runtime / f"{index}.err").read_bytes()
    # While an owner writes, defer parsing the incomplete final record.
    if live:
        data = data[:len(data) // RECORD.size * RECORD.size]
    require(len(data) % RECORD.size == 0, "partial diagnostic record")
    return [(t, tag, generation, keys.index(peer), target.hex())
            for t, tag, generation, peer, target in RECORD.iter_unpack(data)]


def wait_event(runtime, keys, children, index, tag):
    """Use a real delivery or retirement as the scheduling boundary."""
    deadline = time.monotonic() + 12
    # This loop reads only diagnostic files outside the live archives.
    while time.monotonic() < deadline:
        require(all(p.poll() is None for p in children), "owner exited")
        # Never schedule the next donor from a guessed delay.
        if any(event[1] == tag for event in trace(runtime, index, keys, True)):
            return
        time.sleep(0.02)
    raise RuntimeError(("missing event", index, tag))


def outcome(runtime, keys, case, target, receiver, prior, canonical):
    """Distinguish a fresh walk, reuse of a busy hint and a missed opportunity."""
    trace5 = trace(runtime, 5, keys)
    held = [e for e in trace(runtime, 1, keys) if e[1] == HELD]
    require(len(held) == 1 and held[0][2] and held[0][3:] == (5, target), "wrong deferred request")
    require(len(trace5) >= 3, "missing receiver observations")
    hello, fetch = trace5[:2]
    require(hello[1] == HELLO and hello[3:] == (1, target), "first greeting")
    require(fetch[1] == FETCH and fetch[2:] == hello[2:], "wrong initial fetch")
    # Only a lost initial donor may have no remaining generation at retirement.
    for event in trace5:
        require(event[4] == target, "unrelated target")
        lost = case == "lost" and event[1] == RETIRED
        require(bool(event[2]) != lost, "unexpected link generation")
    require(all(a[0] <= b[0] for a, b in zip(trace5, trace5[1:])), "clock regression")
    retired = [e for e in trace5 if e[1] == RETIRED]
    require(len(retired) == 1 and retired[0][3:] == fetch[3:], "wrong retirement")
    end = retired[0][0]
    elapsed = end - fetch[0]
    require(fetch[0] <= held[0][0] < end, "deferred outside walk")
    # Loss must be detected before ordinary timeout, without accepting a stale generation.
    if case == "lost":
        require(elapsed < 5000, "loss test reached timeout")
    # All other cases require the actual initial fetch deadline on the same connection.
    else:
        require(retired[0][2] == fetch[2] and 5000 <= elapsed < 8000, "fetch deadline")
    tags = [e[1] for e in trace5]
    prefix = [HELLO, FETCH, RETIRED]
    # The control must have no alternate provider.
    if case == "control":
        require(tags == prefix, "unexpected control traffic")
    # A busy anchor must arrive before retirement, with no later greeting or announcement.
    elif case in ("early", "lost", "stale"):
        prefix.insert(2, BUSY)
    # Start a distinct provider only after the slow request timed out.
    else:
        prefix.append(HELLO)
    require(tags[:len(prefix)] == prefix, "wrong hint schedule")
    tail = trace5[len(prefix):]
    result = dict(case=case, retirement_ms=elapsed, target=target, events=trace5, held=held[0],
                  best=receiver["history"][receiver["best"]]["slot"],
                  finalized=receiver["history"][receiver["finalized"]]["slot"])
    # Donor three is the only allowed alternate and must announce the same target.
    if case != "control":
        alternate = trace5[3 if case == "fresh" else 2]
        require(alternate[3] == 3, "wrong alternate")
        result["hint_from_retirement_ms"] = alternate[0] - end
    # Successful recovery needs both authenticated CE 128 admission and signed history.
    if case in ("fresh", "early", "lost"):
        require(tags[len(prefix):] == [FETCH, PAGE], "expected exactly one alternate request")
        require(all(e[2:] == alternate[2:] for e in tail), "wrong response source")
        # A saved alternate must be scheduled on the original retirement turn.
        if case != "fresh":
            require(tail[0][0] == end, "late automatic retry")
        require(receiver["history"] == canonical and receiver["best"] == receiver["finalized"] == target,
                "incomplete recovery")
        result.update(progress="fresh hint" if case == "fresh" else "automatic retry",
                      page_from_fetch_ms=tail[1][0] - tail[0][0])
    # Without an eligible donor, neither a second walk nor import is permitted.
    else:
        require(not tail and receiver["history"] == prior["history"], "unexpected history")
        require(receiver["best"] == receiver["finalized"] == prior["finalized"], "unexpected progress")
        result["progress"] = "no alternate" if case == "control" else "alternate disconnected"
    return result


def exercise(base, image, level, case, runtime):
    """Keep receiver five alive throughout, including across donor shutdowns."""
    isolated(base, runtime)
    before, reservations = snapshot(runtime, level)
    target = before[1]["finalized"]
    # The donor snapshots must agree and the earlier receiver must be on their path.
    for i, node in enumerate(before):
        require(node["position"] == i and node["best"] == node["finalized"], "initial heads")
        expected = 2 if i == 5 else 11
        require(node["history"][node["best"]]["slot"] == expected, "initial height")
        # Only five starts from the pre-outage copy.
        if i != 5:
            require(node["history"] == before[1]["history"], "donor history")
    require(list(before[5]["history"].items()) == list(before[1]["history"].items())[:3],
            "receiver is not on donor branch")
    overlay = runtime / "layout"
    original = overlay.read_bytes()
    require(len(original) == 2436, "empty Tiny panel required")
    payload = layout()[1] + original[2428:]
    overlay.write_bytes(payload)
    keys = [payload[30+400*i:62+400*i] for i in range(6)]
    binary = runtime / "proof-only"
    shutil.copy(image, binary)
    with ExitStack() as stack:
        children = {}
        owners = {}

        def start(index):
            """The recover command cannot resume signing from an archived copy."""
            command = [binary, "recover", runtime / str(index), runtime / f"{index}.rxn", "--loopback", overlay]
            owners[index] = stack.enter_context(ExitStack())
            child = owners[index].enter_context(owner(command))
            ready(child)
            children[index] = child

        start(1)
        start(5)
        wait_event(runtime, keys, children.values(), 1, HELD)
        # An early donor must deliver its hint while the first query is still active.
        if case in ("early", "lost", "stale"):
            start(3)
        # Close only after the actual busy anchor, never while a peer is still joining.
        if case in ("lost", "stale"):
            wait_event(runtime, keys, children.values(), 5, BUSY)
            index = 1 if case == "lost" else 3
            owners[index].close()
            del children[index]
        wait_event(runtime, keys, children.values(), 5, RETIRED)
        # A fresh greeting can trigger another walk only after the first is retired.
        if case == "fresh":
            start(3)
        until(time.time() + 10, list(children.values()))
    after, current = snapshot(runtime, level)
    require(reservations == current, "changed reservations")
    # Verify the durable prefix and exact local signing records across every restart.
    for old, new in zip(before, after):
        compare(old, new)
        # A donor cannot acquire new history from the lagging receiver.
        if old["position"] != 5:
            require(old["history"] == new["history"] and new["best"] == new["finalized"] == target,
                    "changed donor history")
        # Acquiring ballots does not authorize local voting or proposal changes.
        for field in ("votes", "proposals", "watermark"):
            require(old["safety"][field] == new["safety"][field], "changed " + field)
    return outcome(runtime, keys, case, target, after[5], before[5], before[1]["history"])


# Never open archives or run participants on import.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("panel", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    # Every run starts from an uncontaminated copy of the exact stopped panel.
    for case in ("control", "early", "fresh", "lost", "stale"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            result = exercise(args.panel, args.binary, args.level, case, Path(directory) / "panel")
            print(json.dumps(result, sort_keys=True), flush=True)
