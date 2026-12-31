# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build public Tiny extrinsics before running the standalone pending-audit test."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import tempfile

from panel import ROOT, agreement, inspect, owner, prepare, read_stopped, ready, require, until
from validate import exercise
from reportbranch import ed25519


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


def sources(wire):
    """Derive both guarantor identities from the exact signed slot-two guarantee."""
    suffix = wire[731:868]
    require(suffix[:5] == bytes([2, 0, 0, 0, 2]), "credential count")
    pair = [int.from_bytes(suffix[i:i+2], "little") for i in (5, 71)]
    require(pair == [0, 3], "unexpected signer rotation")
    return pair, ed25519(6, b"")[0]


def remote(runtime, mode, pair, keys):
    """Validate every successful retrieval against a remote signer in the guarantee."""
    # The trace contains fixed-length identities, including duplicate receptions.
    for index in range(6):
        trace = (runtime / f"{index}.err").read_bytes()
        # Missing or altered work cannot produce a positive evaluation.
        if mode != "direct":
            require(not trace, "unexpected direct success")
            continue
        authorized = {keys[i*32:(i+1)*32] for i in pair if i != index}
        require(trace and len(trace) % 32 == 0, "missing or truncated CE147 peer")
        # A valid first delivery cannot authorize any other source.
        for at in range(0, len(trace), 32):
            require(trace[at:at+32] in authorized, "unexpected CE147 source")
    print("verified six CE147 traces", mode)


def main():
    """Generate an independent reference and run six owners with no online oracle."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--retrieval", choices=("direct", "missing", "mismatch"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        wires, roots, bundle = exercise(Path(directory), "-O" + args.level)
    payload = encode(wires)
    # The pending control keeps the original RXP1 profile and no bundle.
    if args.retrieval:
        payload = b"RXA1" + payload[4:]
    runtime = args.runtime.resolve()
    commands, epoch = prepare(args.binary, args.configs, runtime)
    with (runtime / "layout").open("ab") as overlay:
        overlay.write(payload)
    # Resolve the fixture identities before starting the process owners.
    pair, keys = sources(wires[1])
    # The two guarantors can independently check their underlying package.
    if args.retrieval in ("direct", "mismatch"):
        # Keep the encoded length intact while changing the package hash.
        if args.retrieval == "mismatch":
            bundle = bundle[:-1] + bytes([bundle[-1] ^ 1])
        (runtime / "bundle").write_bytes(bundle)
        # No client outside the accepted credential set receives this file.
        for index in pair:
            commands[index][-1:-1] = ["--bundle", runtime / "bundle"]
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for command in commands]
        # All six owners compute their own slot and select their own parent.
        for child in owners:
            ready(child)
        (runtime / "epoch").write_text(str(epoch))
        until(epoch + 39, owners)
    verify(runtime, wires, roots, args.level)
    # Trace collection is restricted to the explicit diagnostic build.
    if args.retrieval:
        remote(runtime, args.retrieval, pair, keys)


# This signed fixture remains separate from PR checks.
if __name__ == "__main__":
    main()
