# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run a recovery-only node_state_probe image on a stopped RXJ1 pending panel."""

import argparse
from pathlib import Path
import shutil
import struct
import tempfile
import time

from panel import ROOT, inspect, layout, owner, ready, read_stopped, require
from restart import record, sealed

TRACE = struct.Struct("<32s32s32sQQQQ")


def snapshot(panel, index, level):
    """Independently verify and copy one stopped archive under the owner lock."""
    rows, image = read_stopped(panel / str(index), include_file=True)
    summary = inspect(rows, level, True)
    final = summary["finalized"]
    require(summary["position"] == index and summary["history"][final]["slot"] == 3, "wrong fixture")
    target = bytes.fromhex(final)
    link = sealed(rows[b"H" + target])
    state = record(rows[b"B" + target], link[64:], target, link[:32], False)[0]
    return image, summary["revision"], (target, link[:32], state)


def exercise(runtime, panel, images, interrupted):
    """Stop once after one partial page, then restart from the same private copies."""
    overlay = runtime / "layout"
    original = (panel / "layout").read_bytes()
    _, fresh = layout()
    require(original[28:2428] == fresh[28:] and original[2436:2440] == b"RXJ1", "public journal layout")
    overlay.write_bytes(fresh + original[2428:])

    def command(index):
        """Use only the standalone executable and this owner's local inputs."""
        return [runtime / "ragnarox", "recover", runtime / str(index), panel / f"{index}.rxn",
                "--loopback", overlay]

    log = runtime / "5.err"
    goal = TRACE.size * (1 if interrupted else 9)
    with owner(command(1)) as server:
        ready(server)
        with owner(command(5)) as client:
            ready(client)
            deadline = time.monotonic() + 30
            # Observe only the diagnostic stream while either archive is open.
            while log.stat().st_size < goal:
                require(server.poll() is None and client.poll() is None, "early probe exit")
                require(time.monotonic() < deadline, ("page timeout", log.stat().st_size))
                time.sleep(0.01)
    traces = {}
    # Reacquire the lock after shutdown and check the whole SQLite file.
    for index, image in images.items():
        require(read_stopped(runtime / str(index), include_file=True)[1] == image, "archive changed")
        path = runtime / f"{index}.err"
        traces[index] = list(TRACE.iter_unpack(path.read_bytes()))
        path.write_bytes(b"")
    require(len(traces[5]) * TRACE.size == goal and len(traces[1]) == len(traces[5]), "event count")
    return fresh, traces


def verify(layout_bytes, traces, revisions, reference, interrupted):
    """Check both authenticated directions, exact page boundaries and both frame caps."""
    target, root, state = reference
    values = list(state.values())
    require(len(values) == 19, "posterior size")
    # Match each reported peer against the independent public identity roster.
    for index, peer in ((1, 5), (5, 1)):
        start = 30 + peer * 400
        expected = (layout_bytes[start:start + 32], target, root, revisions[index])
        require(all(row[:4] == expected for row in traces[index]), ("wrong peer or target", index))
    require(all(row[4:] == (0, 0, 19) for row in traces[1]), "server view")
    pages = [row[4:] for row in traces[5]]
    require(pages[0] == (640, 318, 3), "partial first page")
    # Interrupted staging cannot produce a complete result.
    if interrupted:
        return
    require(pages[1] == (0, 0, 0) and pages[2] == pages[0], "stale rejection and fresh prefix")
    count = total = 0
    oversized = []
    # The last verified page must prove an empty suffix after all 19 entries.
    for proof, body, end in pages[2:]:
        require(0 < proof <= 31808 and proof % 64 == 0 and body <= 262144, "hard frame limit")
        require(count <= end <= 19, "cursor")
        batch = values[count:end]
        size = sum(32 + max(0, (len(v).bit_length() - 1) // 7) + len(v) for v in batch)
        require(size == body, "canonical pairs")
        # Count both LE32 frame lengths in the soft request budget.
        if proof + body + 8 > 4096:
            require(len(batch) == 1, "oversize without singleton")
            oversized.append(len(batch[0]))
        total += body
        count = end
    require(oversized == [5120] and total == 15418 and count == 19, "complete Tiny state")
    require(pages[-1] == (128, 0, 19) and all(p[1] for p in pages[2:-1]), "terminal proof")
    print(target.hex(), root.hex(), revisions, pages[2:], oversized, flush=True)


def main():
    """Run on disposable copies only, without passing a target or state to either peer."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("panel", type=Path)
    parser.add_argument("--level", choices=("0", "3"), required=True)
    args = parser.parse_args()
    panel = args.panel.resolve()
    images, revisions, references = {}, {}, {}
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        runtime = Path(tmp)
        shutil.copy(args.binary, runtime / "ragnarox")
        # Each owner gets its own private, byte-identical database.
        for index in (1, 5):
            images[index], revisions[index], references[index] = snapshot(panel, index, args.level)
            data = runtime / str(index)
            data.mkdir(mode=0o700)
            db = data / "node.sqlite"
            db.write_bytes(images[index])
            db.chmod(0o600)
        require(revisions[1] != revisions[5] and references[1] == references[5], "distinct local histories")
        # A fresh process must restart at the beginning after interruption.
        for interrupted in (True, False):
            fresh, traces = exercise(runtime, panel, images, interrupted)
            verify(fresh, traces, revisions, references[5], interrupted)


# Run only on an explicitly selected pair of stopped public fixtures.
if __name__ == "__main__":
    main()
