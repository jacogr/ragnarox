# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise Tiny BEEFY intake at two distinct finalized positions."""

import sys
from pathlib import Path

from adapter import require
from mesh import arguments, folder, run
from consensus import finalize, library, restart
from evidenceflow import EvidenceFlow
from reportbranch import ROOT


def reject(receiver, kind, packet):
    """Reject malformed bodies before any position is retained."""
    peer = b""
    wrong = 245 if kind == 244 else 244
    require(receiver.handle(wrong, peer, (packet,)) is None, "wrong stream")
    require(receiver.handle(kind, peer, (packet, packet)) is None, "second message")
    require(receiver.handle(kind, peer, (packet[:-1],)) is None, "truncated evidence")
    # Change magic, genesis, target, root, roster, payload, count, position and signature.
    for offset in (0, 5, 37, 69, 101, 133, 174, 176, len(packet) - 1):
        changed = bytearray(packet)
        changed[offset] ^= 1
        require(receiver.handle(kind, peer, (bytes(changed),)) is None, f"field {offset}")


def check(mesh, nodes):
    """Use one public signing session for each of three finalized nodes."""
    apps = [EvidenceFlow(node) for node in nodes[:3]]
    paths = [app.activate() for app in apps]
    require(len(paths[0]) >= 2 and paths[0] == paths[1] == paths[2], "finality mismatch")
    receiver = apps[0]
    releases = []
    require(not receiver.activate(), "duplicate activation")
    # The genesis anchor has no newly finalized posterior to sign.
    try:
        receiver.request(244, None, target=receiver.genesis)
    # Refuse the unknown predecessor without entering the signer.
    except ValueError:
        pass
    # Signing genesis would invent an extra journal position.
    else:
        raise ValueError("genesis release")
    # A fresh receiver cannot aggregate before collecting individual shares.
    try:
        receiver.request(245, None)
    # No partial aggregate can be returned.
    except ValueError:
        pass
    # Successful construction here would bypass enrollment and intake.
    else:
        raise ValueError("empty group")
    first, last = paths[0][0], paths[0][-1]
    # Revisit the earlier finalized target after advancing the local cursor.
    for target in (last, first):
        packets = [app.request(244, None, target=target)[0] for app in apps]
        require(packets[0][37:69] == target, "wrong release")
        releases.extend(packets)
        reject(receiver, 244, packets[0])
        # A known hash from another position cannot replace the verified posterior.
        other = last if target == first else first
        previous = receiver.shares[other].copy()
        stale = packets[1][:37] + other + packets[1][69:]
        require(mesh.deliver(1, 0, 244, (stale,), receiver.handle) is None, "stale binding")
        require(not receiver.shares[target] and previous == receiver.shares[other], "invalid share retained")
        # A receiver may relay two overlapping groups without summing coverage.
        for i, packet in enumerate(packets):
            require(mesh.deliver(i, 0, 244, (packet,), receiver.handle) == (), "share intake")
            require(receiver.handle(244, None, (packet,)) == (), "duplicate intake")
            require(len(receiver.shares[target]) == i + 1, "duplicate position")
            # Exercise both a pair and its three-member superset.
            if i:
                group, = receiver.request(245, None, target=target)
                reject(receiver, 245, group)
                require(len(receiver.groups[target]) == i - 1, "invalid aggregate retained")
                require(mesh.deliver(0, 1, 245, (group,), apps[1].handle) == (), "aggregate intake")
                positions = tuple(sorted(app.node.index for app in apps[:i + 1]))
                relay = apps[1].groups[target][positions]
                require(mesh.deliver(1, 0, 245, (relay,), receiver.handle) == (), "relayed group")
                require(receiver.handle(245, None, (group,)) == (), "duplicate group")
        positions = [app.node.index for app in apps]
        expected = {tuple(sorted(positions[:n])) for n in (2, 3)}
        require(set(receiver.groups[target]) == expected, "overlap accounting")
    return releases, receiver


def exercise(mesh):
    """Check earlier and later finalized evidence after a signed fork and reopen."""
    provider = ROOT / "build/bls/release" / ("librx_bls.dylib" if sys.platform == "darwin" else "librx_bls.so")
    source = Path(__file__).with_name("beefybranch.xlls")
    lib = library(folder(mesh.path, "consensus"), mesh.level, source, (provider,))
    group = finalize(mesh, lib)
    before, old = check(mesh, group)
    reopened = restart(mesh, lib, group)
    require(old.handle(244, None, (before[0],)) is None, "retired intake")
    # Stale callbacks must never operate on a retired native coordinator.
    try:
        old.request(244, None)
    # The old on-disk reservation remains available to the new coordinator.
    except ValueError:
        pass
    # A successful release would bypass the reopened writer.
    else:
        raise ValueError("retired release")
    after, _ = check(mesh, reopened)
    require(after == before, "changed release after restart")
    print(mesh.level, "individuals and overlapping groups checked before and after restart", flush=True)


# Use the same signed and audited histories as the local consensus fixture.
if __name__ == "__main__":
    run(arguments(), exercise)
