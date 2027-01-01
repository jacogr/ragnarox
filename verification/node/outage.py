# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Interrupt a public Tiny validator before the active roster changes."""

import argparse
from contextlib import ExitStack
import json
import math
from pathlib import Path
import shutil
import struct
import time

from continuous import policies, prepare_live, publish, reservations, run
from epochgrid import PIN
from panel import agreement, compare, inspect, owner, read_stopped, ready, require, until

ABSENT = 5
STOP, RETURN, END = 143, 166, 186


def changes(path, live=False):
    """Read policy publications independently of signer and greeting events."""
    raw = path.read_bytes()
    # While the writer is running only complete trace pairs can be observed.
    if live:
        raw = raw[:len(raw) // 16 * 16]
    require(len(raw) % 16 == 0, "truncated policy trace")
    return [(slot, revision) for slot, revision in struct.iter_unpack("<QQ", raw) if slot >= 25]


def launch(binary, base):
    """Schedule on the original six-second clock, without waiting for any chain decision."""
    commands, epoch = prepare_live(binary, base, epoch_offset=-66)
    children = [None] * 6
    report = {"epoch": epoch, "absent": ABSENT, "schedule": [STOP, RETURN, END]}

    def start(stack, i):
        """Reuse the original image, pinned configuration, layout and data directory."""
        children[i] = stack.enter_context(owner(commands[i]))
        publish(base, children)

    def running():
        """Exclude only the intentionally absent process from liveness checks."""
        return [child for child in children if child is not None]

    def closed():
        """Publish the all-offline observation between sessions."""
        children[:] = [None] * 6
        publish(base, children)

    # Always terminate observation after owner cleanup, even if a node fails.
    try:
        # Keep the five healthy owners and their transports running continuously.
        with ExitStack() as stack:
            # The returning identity must miss the entire slot-24 authoring window.
            with ExitStack() as interrupted:
                # Only position five is assigned the shorter first lifetime.
                for i in range(6):
                    start(interrupted if i == ABSENT else stack, i)
                # All six owners start before the second scheduled proposal.
                for child in running():
                    ready(child)
                require(time.time() < epoch + 72, "late startup")
                until(epoch + STOP, running())
                report["survivors"] = [c.pid for c in children[:ABSENT]]
                report["stop_request"] = time.monotonic()
            report["offline"] = time.monotonic()
            report["stopped"] = time.time() - epoch
            children[ABSENT] = None
            publish(base, children)
            require(report["stopped"] < 144, "missed outage window")
            shutil.copytree(base / str(ABSENT), base / "stopped")
            log = base / f"{ABSENT}.err"
            log.rename(base / f"{ABSENT}.before")
            until(epoch + RETURN, running())
            # Preserve evidence available before the return, regardless of its contents.
            report["prior"] = {str(i): changes(base / f"{i}.err", True) for i in range(6) if i != ABSENT}
            report["returned"] = time.time() - epoch
            origin = time.monotonic()
            report["resume"] = origin
            start(stack, ABSENT)
            report["pid"] = children[ABSENT].pid
            ready(children[ABSENT])
            report["ready_ms"] = math.ceil((time.monotonic() - origin) * 1000)
            report["policy_ms"] = None
            # The sample is an upper bound on policy installation, independent of final agreement.
            while time.time() < epoch + END:
                # Capture only the first epoch-two announcement after return.
                if report["policy_ms"] is None and changes(log, True):
                    report["policy_ms"] = math.ceil((time.monotonic() - origin) * 1000)
                until(min(epoch + END, time.time() + 0.05), running())
            report["end"] = time.monotonic()
        closed()
        (base / "outage.json").write_text(json.dumps(report, indent=2) + "\n")
        # Keep the stopped archives before a second startup could conceal lag.
        for i in range(6):
            (base / f"{i}.err").rename(base / f"{i}.first")
            shutil.copytree(base / str(i), base / f"{i}.closed")
        run(base, commands, epoch, True)
    # Release the observer even if startup or shutdown fails.
    finally:
        closed()
        (base / "finished").touch()


def observations(log, report, node):
    """Match complete MCP rounds wholly contained in the required process windows."""
    target = node["finalized"]
    block = node["history"][target]
    expected = dict(hash=target, slot=25, posteriorRoot=block["root"], parent=block["parent"])
    five = recovered = None
    deadline = min(report["end"], report["resume"] + END - report["returned"])
    with log.open() as stream:
        # The independent observer timestamps a batch before launch and after all reads.
        for line in stream:
            row = json.loads(line)
            # Its final marker is outside the measurement windows.
            if "finished" in row:
                break
            samples = row["samples"]
            start, end = row["start"], row["end"]
            require(len(samples) == 6 and start <= end, "invalid observation")
            # A partial SDK read cannot establish durable agreement.
            if any("gap" in item or item["heads"]["finalized"] != expected for item in samples[:5]):
                continue
            # Samples from the full restart cannot certify the uninterrupted quorum.
            if [s["pid"] for s in samples[:ABSENT]] != report["survivors"]:
                continue
            absent = samples[ABSENT]
            # Confirm independent five-owner progress before even starting the sixth.
            if report["offline"] <= start and end < report["resume"] and absent["pid"] is None:
                five = end
            # Exclude both the outage and the subsequent full restart from recovery.
            if (report["resume"] <= start and end < deadline and recovered is None
                    and absent["pid"] == report["pid"] and "gap" not in absent
                    and absent["heads"]["finalized"] == expected):
                recovered = end
    require(five is not None, "no complete five-owner final25 sample during outage")
    require(recovered is not None, "no complete six-owner final25 sample before restart")
    return math.ceil((recovered - report["resume"]) * 1000)


def verify(base, level, log):
    """Require independent progress, preserved signing history and durable convergence."""
    report = json.loads((base / "outage.json").read_text())

    def read(name, i):
        """Verify the original identity and the finalized order of voting keys."""
        rows = read_stopped(base / name)
        node = inspect(rows, level, True, expected_genesis=PIN, rotating=True)
        require(node["position"] == i, "misplaced owner")
        return rows, node

    _, before = read("stopped", ABSENT)
    require(report["absent"] == ABSENT and report["schedule"] == [STOP, RETURN, END], "schedule")
    require(STOP <= report["stopped"] < 144 and RETURN <= report["returned"] < RETURN + 1,
            "late stop or return")
    require(report["stop_request"] <= report["offline"] < report["resume"] < report["end"], "clock order")
    require(before["history"][before["finalized"]]["slot"] == 23, "wrong stopping point")
    require(max(b["slot"] for b in before["history"].values()) == 23, "already had boundary")
    require(before["safety"]["cursor"] == [0, 14], "not ready for the boundary round")
    nodes = []
    # Audit every archive even when the interrupted owner remained behind.
    for i in range(6):
        closed, first = read(f"{i}.closed", i)
        rows, node = read(str(i), i)
        compare(first, node)
        print(i, first["history"][first["finalized"]]["slot"], first["safety"]["cursor"],
              node["history"][node["finalized"]]["slot"], node["safety"]["cursor"], flush=True)
        # The absent owner must retain all pre-outage commitments and responses.
        if i == ABSENT:
            compare(before, first)
        nodes.append((closed, first, rows, node))
    # Every healthy owner must have activated independently before the return.
    for i, (closed, first, rows, node) in enumerate(nodes):
        events = changes(base / f"{i}.first")
        require(len(events) == 1, (i, "missing or repeated handoff"))
        # Only the uninterrupted owners can publish before the scheduled return.
        if i != ABSENT:
            require(report["prior"][str(i)] == [list(events[0])], (i, "late transition"))
        require(events[0][1] <= first["revision"], "unknown handoff revision")
        first_trace = list(struct.iter_unpack("<QQ", (base / f"{i}.first").read_bytes()))
        # On return the original grid can reconnect before the next policy takes effect.
        if i == ABSENT:
            early = list(struct.iter_unpack("<QQ", (base / f"{i}.before").read_bytes()))
            before_change = first_trace[:first_trace.index(events[0])]
            require(all(tag in (3, 4) or (tag == 0 and peer < ABSENT)
                        for tag, peer in before_change), "unexpected returning policy")
            require(not changes(base / f"{i}.before"), "premature handoff")
            require(all(value <= before["revision"] for tag, value in early if tag >= 13),
                    "unrecorded policy before stop")
            # Check each lifetime against the appropriate greeting policy.
            policies(early + first_trace[len(before_change):], closed, first, [1, 2])
            first_trace = early + first_trace
        # The uninterrupted peers publish both changes in one process lifetime.
        else:
            policies(first_trace, closed, first, [1, 2])
        calls = reservations(closed, first)
        require([e for e in first_trace if e[0] in (3, 4)] == calls, "wrong local signing callbacks")
        require(first["history"] == nodes[0][1]["history"], "different signed histories")
        restored = list(struct.iter_unpack("<QQ", (base / f"{i}.err").read_bytes()))
        policies(restored, rows, node, [2])
        require(not any(tag in (3, 4) for tag, _ in restored), "repeated callback")
        require(rows == closed, (i, "restart changed archive"))
    require(0 < (report["policy_ms"] or 0) <= (END - report["returned"]) * 1000, "late handoff")
    result = agreement([n[3] for n in nodes])
    require(result["unique_votes"] == 180, "incomplete vote coverage")
    delay = observations(log, report, nodes[0][1])
    print("policy observed ms", report["policy_ms"], "finality observed ms", delay)
    print(result["slot"], result["finalized"], result["root"])


def main():
    """Run only on an explicit, fresh output directory with the continuous image."""
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    live = actions.add_parser("launch")
    live.add_argument("binary", type=Path)
    live.add_argument("base", type=Path)
    stopped = actions.add_parser("verify")
    stopped.add_argument("base", type=Path)
    stopped.add_argument("log", type=Path)
    stopped.add_argument("--level", required=True, choices=("0", "3"))
    args = parser.parse_args()
    base = args.base.resolve()
    # The independent watcher must finish before the stopped phase reads its log.
    if args.action == "launch":
        launch(args.binary.resolve(), base)
    # Verification never starts or signals the validators.
    else:
        verify(base, args.level, args.log.resolve())


# Importing schedule helpers must never start validators.
if __name__ == "__main__":
    main()
