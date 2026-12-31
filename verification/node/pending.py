# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build public Tiny extrinsics before running the standalone pending-audit test."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import tempfile

from panel import ROOT, agreement, inspect, owner, prepare, read_stopped, ready, require, until
from validate import exercise


def encode(wires):
    """Supply only the two signed bodies to the test authors."""
    out = bytearray(b"RXP1")
    # These first-epoch fallback headers have neither marks nor tickets.
    for block in wires[1:]:
        body = block[297:]
        out += len(body).to_bytes(2, "little") + body
    return bytes(out)


def verify(runtime, wires, roots, level):
    """Require the actual signed release, with no supplied audit verdict."""
    nodes = []
    # Read each archive only after every process has shut down.
    for position in range(6):
        rows = read_stopped(runtime / str(position))
        node = inspect(rows, level, True)
        nodes.append(node)
        require(len(node["history"]) == 4, "missing admitted release")
        require(node["best"] == node["finalized"], "unexpected best")
        require(node["history"][node["best"]]["slot"] == 2, "pending child changed finality")
        require(node["history"] == nodes[0]["history"], "history mismatch")
        # Check each complete signed record and posterior commitment.
        for key, block in node["history"].items():
            slot = block["slot"]
            # The genesis has no signed wire.
            if slot:
                require(wires[slot - 1] in rows[b"B" + bytes.fromhex(key)], "signed wire mismatch")
                require(block["root"] == roots[slot - 1].hex(), "posterior root mismatch")
    result = agreement(nodes)
    require(not result["missing"], "missing signed evidence")
    print("six admitted slot 3, best and finalized slot 2", result["checked_signatures"])


def main():
    """Generate an independent reference and run six owners with no online oracle."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        wires, roots = exercise(Path(directory), "-O" + args.level)
    payload = encode(wires)
    runtime = args.runtime.resolve()
    commands, epoch = prepare(args.binary, args.configs, runtime)
    with (runtime / "layout").open("ab") as overlay:
        overlay.write(payload)
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for command in commands]
        # All six owners compute their own slot and select their own parent.
        for child in owners:
            ready(child)
        (runtime / "epoch").write_text(str(epoch))
        until(epoch + 39, owners)
    verify(runtime, wires, roots, args.level)


# This signed fixture remains separate from PR checks.
if __name__ == "__main__":
    main()
