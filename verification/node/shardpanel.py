# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Capture bounded public Tiny shard receipts through a two-stage outage."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

from panel import ROOT, agreement, compare, inspect, owner, prepare, read_stopped, ready, require, until
from pending import ed25519, sources
from availability import direct, reopen
from validate import exercise

ROW = struct.Struct("<QQQ32s32s32sQQQQ")


def clock():
    """Match the native event clock in milliseconds."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1_000_000


def schedule(args, wires, bundle):
    """Stop only processes and never direct a protocol decision."""
    base = args.runtime
    commands, epoch = prepare(args.binary, args.configs, base)
    (base / "epoch").write_text(str(epoch))
    (base / "bundle").write_bytes(bundle)
    body = wires[1][297:]
    with (base / "layout").open("ab") as layout:
        layout.write(b"RXD1" + len(body).to_bytes(2, "little") + body + bytes(2))
    guarantors, _ = sources(wires[1])
    # The absent validator must recover without the original bundle.
    for index in guarantors:
        commands[index][-1:-1] = ["--bundle", base / "bundle"]
    times = []

    def start(stack, index):
        """Bracket each launch and ready signal with the same clock."""
        before = clock()
        child = stack.enter_context(owner(commands[index]))
        ready(child)
        times.append([index, before, clock()])
        return child

    with ExitStack() as stack:
        peers = [start(stack, i) for i in (1, 2)]
        with ExitStack() as group:
            rest = [start(group, i) for i in (0, 3, 4)]
            with ExitStack() as initial:
                until(epoch + 10, peers + rest + [start(initial, 5)])
            shutil.copytree(base / "5", base / "stopped")
            until(epoch + 29, peers + rest)
        with ExitStack() as partial:
            until(epoch + 44, peers + [start(partial, 5)])
        shutil.copytree(base / "5", base / "partial")
        peers.append(start(stack, 5))
        until(epoch + 50, peers)
        peers.append(start(stack, 4))
        until(epoch + 59, peers)
        peers.extend(start(stack, i) for i in guarantors)
        until(epoch + 80, peers)
    (base / "lifecycle.json").write_text(json.dumps(times))
    return times


def capture(base, times):
    """Separate ordinary head observations and the five accepted framed responses."""
    path = base / "5.err"
    require(path.stat().st_size <= 65536, "oversized diagnostic capture")
    raw = path.read_bytes()
    (base / "5.raw").write_bytes(raw)
    heads = bytearray()
    events, receipts = [], []
    offset = 0
    # Each tag 138 is immediately followed by one complete accepted receipt.
    while offset < len(raw):
        row = raw[offset:offset + ROW.size]
        ms, rev, tag, peer, root, lookup, count, index, valid, own = ROW.unpack(row)
        offset += ROW.size
        # The normal trace uses the tag field for the bounded statement count.
        if tag <= 18:
            heads.extend(row)
            continue
        require(tag in (138, 139, 145) and len(events) < 7, "unexpected event")
        events.append([ms, rev, tag, peer.hex(), root.hex(), lookup.hex(), count, index, valid, own])
        # Only accepted receipts carry the extra frame payload.
        if tag == 138:
            size, = struct.unpack_from("<Q", raw, offset + 124)
            end = offset + 132 + size
            require(0 < size <= 427 and end <= len(raw), "invalid proof boundary")
            receipts.append(dict(session=2 if ms < times[-4][1] else 3, monotonic_ms=ms,
                                 revision=rev, sourceEd=peer.hex(), count=count, index=index,
                                 request=raw[offset:offset+34].hex(),
                                 chunk=raw[offset+34:offset+124].hex(),
                                 justification=raw[offset+132:end].hex()))
            offset = end
    path.write_bytes(heads)
    (base / "receipts.json").write_text(json.dumps(receipts, indent=2))
    (base / "shards.json").write_text(json.dumps(events, indent=2))
    return events


def verify(base, times, events, wires, roots, level):
    """Distinguish successful execution and durable release from later consensus."""
    keys = ed25519(6, b"")[0]
    identities = [keys[i:i+32].hex() for i in range(0, 192, 32)]
    require([e[2] for e in events] == [138] * 5 + [139, 145], "unexpected events")
    require([e[6] for e in events] == [1, 2, 1, 2, 3, 3, 3], "wrong threshold")
    require([e[8] for e in events] == [0] * 5 + [1, 1], "unexpected execution")
    require([e[0] for e in events] == sorted(e[0] for e in events), "clock regression")
    # Both attempts must acquire the same two independent sources.
    for start in (0, 2):
        require({identities.index(e[3]) for e in events[start:start+2]} == {1, 2}, "wrong pair")
    require(events[4][3] == identities[4], "unexpected third source")
    require(len({e[7] for e in events[2:5]}) == 3, "repeated coordinate")
    require(len({(e[4], e[5]) for e in events}) == 1, "report changed")
    require(events[1][0] < times[-4][1] <= events[2][0], "wrong session")
    require(events[3][0] < times[-3][1] <= events[4][0], "early third source")
    release = events[-1]
    require(release[0] < times[-2][1], "late judgment")
    partial = read_stopped(base / "partial")
    rows = read_stopped(base / "5")
    require([(k[36], len(v)) for k, v in partial.items() if k.startswith(b"NAS1")] == [(240, 339)],
            "premature local judgment")
    require(all(rows[k] == v for k, v in partial.items() if k.startswith((b"NAS1", b"NAE1"))),
            "lost prefix")
    event, = [v for k, v in rows.items() if k.startswith(b"NAE1") and
              int.from_bytes(k[-2:], "little") == release[-1]]
    require(event[90] == 145 and event[58:90].hex() == identities[5] and
            int.from_bytes(event[42:50], "little") == release[1], "wrong local event")
    heads = list(struct.iter_unpack("<QQQ32s32s32s32s", (base / "5.err").read_bytes()))
    selected = next(row[1] for row in heads if row[3] == row[5])
    final = next(row[1] for row in heads if row[4] == row[5])
    require(release[1] < selected < final, "wrong decision order")
    stopped = inspect(read_stopped(base / "stopped"), level, True)
    interrupted = inspect(partial, level, True)
    require(len(stopped["history"]) == 2 and len(interrupted["history"]) == 4, "wrong catch-up")
    require(interrupted["history"][interrupted["best"]]["slot"] == 2, "premature selection")
    compare(stopped, interrupted)
    nodes = []
    common = None
    roster = [bytes.fromhex(value) for value in identities]
    # Compare every stopped branch with the independently signed reference.
    for index in range(6):
        archive = read_stopped(base / str(index))
        node = inspect(archive, level, True)
        nodes.append(node)
        require(node["best"] == node["finalized"], "heads diverged")
        require(node["history"] == nodes[0]["history"], "history mismatch")
        bodies = {(v[90], v[95:-32]) for k, v in archive.items() if k.startswith(b"NAE1")}
        require(len(bodies) == 12 and sum(kind == 145 for kind, _ in bodies) == 6, "missing releases")
        # Every participant authenticates the same set, even if arrival order differs.
        if common is None:
            common = bodies
        require(bodies == common, "different signed statements")
        direct(base, index, roster)
        reopen(base, index)
        require(len(node["history"]) == 4, "incomplete history")
        # No controller-provided third block is sent to any owner.
        for key, block in node["history"].items():
            slot = block["slot"]
            # The genesis record carries no signed block.
            if slot:
                require(wires[slot - 1] in archive[b"B" + bytes.fromhex(key)], "wire mismatch")
                require(block["root"] == roots[slot - 1].hex(), "root mismatch")
    compare(interrupted, nodes[5])
    result = agreement(nodes)
    require(result["slot"] == 3, "missing finality")
    result.update(release=release[1], selected_revision=selected, final_revision=final,
                  lead_ms=times[-2][1] - release[0])
    (base / "report.json").write_text(json.dumps(result, indent=2))
    files = ["5.raw", "5.err", "shards.json", "receipts.json", "layout", "epoch",
             "lifecycle.json", "bundle", "report.json"]
    files.extend(f"{part}/node.sqlite" for part in ("5", "partial", "stopped"))
    (base / "SHA256SUMS").write_text("".join(
        sha256((base / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in files))
    print("verified release, selection, finality", release[1], selected, final, result["lead_ms"], "ms")


def reject_direct(base):
    """Refuse a supplied bundle on the shard-only owner, even after valid recovery."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        target = Path(directory) / "5"
        shutil.copytree(base / "5", target)
        process = subprocess.run([base / "ragnarox", "run", target, base / "5.rxn", "--loopback",
                                  base / "layout", "--bundle", base / "bundle", "--mcp"],
                                 cwd=directory, env={"PATH": ""}, capture_output=True, timeout=10)
        require(process.returncode == 1 and not process.stdout, "direct work enabled on owner five")


def main():
    """Generate the canonical work before scheduling any processes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    args.runtime = args.runtime.resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        wires, roots, bundle = exercise(Path(directory), "-O" + args.level)
    times = schedule(args, wires, bundle)
    reject_direct(args.runtime)
    verify(args.runtime, times, capture(args.runtime, times), wires, roots, args.level)


# Run only on an explicit diagnostic fixture invocation.
if __name__ == "__main__":
    main()
