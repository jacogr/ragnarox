# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check proof-only catch-up after every process and transport has stopped."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import time

from panel import agreement, compare, inspect, layout, owner, prepare, read_stopped, ready, require, until


def absence(binary, configs, runtime):
    """Stop validator five at slot two and leave it down through the final supported slot."""
    commands, epoch = prepare(binary, configs, runtime)
    with ExitStack() as stack:
        donors = [stack.enter_context(owner(command)) for command in commands[:5]]
        with owner(commands[5]) as last:
            # The first stop occurs while all five future donors are live.
            for child in donors + [last]:
                ready(child)
            until(epoch + 16, donors + [last])
        until(epoch + 92, donors)


def isolated(source, runtime):
    """Recreate the mixed-age public fixture only for the signing-disabled image."""
    runtime.mkdir(mode=0o700)
    shutil.copyfile(source / "layout", runtime / "layout")
    # These archived copies must never resume signing.
    for index in range(6):
        prior = source / ("stopped" if index == 5 else str(index))
        read_stopped(prior)
        shutil.copytree(prior, runtime / str(index))
        shutil.copyfile(source / f"{index}.rxn", runtime / f"{index}.rxn")


def snapshot(runtime, level):
    """Check all signatures and retain the complete signing records before each launch."""
    nodes, reservations = [], []
    # Only open SQLite after the last owner has exited.
    for index in range(6):
        rows = read_stopped(runtime / str(index))
        nodes.append(inspect(rows, level, True))
        reservations.append({k: v for k, v in rows.items() if v.startswith(b"RXR1")})
    return nodes, reservations


def restart(runtime, image, level, prior, seconds, mode):
    """Start the six cold owners with fresh ports and the original signed clock."""
    overlay = runtime / "layout"
    original = overlay.read_bytes()
    require(len(original) == 2436, "expected the empty Tiny fallback profile")
    overlay.write_bytes(layout()[1] + original[2428:])
    with ExitStack() as stack:
        children = []
        # Bind every process to its own stopped directory and original identity.
        for index in range(6):
            command = [image, mode, runtime / str(index), runtime / f"{index}.rxn",
                       "--loopback", overlay, "--mcp"]
            children.append(stack.enter_context(owner(command)))
        # Every peer must pass full journal replay independently.
        for child in children:
            ready(child)
        until(time.time() + seconds, children)
    nodes, reservations = snapshot(runtime, level)
    require(reservations == prior[1], "recovery changed a signing reservation")
    # Proof reception may extend the ballot prefix without authorizing any signatures.
    for old, new in zip(prior[0], nodes):
        compare(old, new)
        require(new["history"] == nodes[0]["history"], "changed signed history")
        require(new["best"] == new["finalized"] == prior[0][0]["finalized"], "cold convergence")
        # Check the exact local signatures as well as the raw reservation bytes.
        for field in ("votes", "proposals", "watermark"):
            require(old["safety"][field] == new["safety"][field], "changed " + field)
    result = agreement(nodes)
    require(result["slot"] == 11, "missing finality")
    print("recovered", result["slot"], result["finalized"], result["checked_signatures"], flush=True)
    return nodes, reservations


def main():
    """Keep the original data directories in the real outage case."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recovery", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--outage", type=Path)
    parser.add_argument("--proof-only", action="store_true", help="use a recovery-only image for a live outage")
    parser.add_argument("--live", type=Path, nargs=2, metavar=("BINARY", "CONFIGS"))
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    require(bool(args.outage) != bool(args.live), "select --outage or --live")
    runtime = args.runtime.resolve()
    # Archived outage snapshots can lack signatures that other peers remember.
    if args.outage:
        isolated(args.outage.resolve(), runtime)
    # A genuine absence keeps the original directories throughout.
    else:
        absence(*args.live, runtime)
    initial = snapshot(runtime, args.level)
    # Require exact checkpoints before testing any recovery.
    for index, node in enumerate(initial[0]):
        require(node["best"] == node["finalized"], "initial heads disagree")
        require(node["history"][node["best"]]["slot"] == (2 if index == 5 else 11), "initial slot")
        shutil.copytree(runtime / str(index), runtime / f"prior-{index}")
    image = runtime / "restart-image"
    shutil.copy(args.recovery, image)
    mode = "recover" if args.outage or args.proof_only else "run"
    recovered = restart(runtime, image, args.level, initial, 25 if args.outage else 22, mode)
    # Replay the imported catch-up proof on a second independent cold start.
    final = restart(runtime, image, args.level, recovered, 22, mode)
    (runtime / "report.json").write_text(json.dumps(agreement(final[0]), indent=2) + "\n")


# The two wall-clock schedules are explicit local tests.
if __name__ == "__main__":
    main()
