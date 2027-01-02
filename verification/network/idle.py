# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check idle reconnects or maintained validator dials with real QUICHE timers."""

import argparse
from contextlib import ExitStack
import ctypes as c
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from adapter import ERROR, Endpoint, PROTOCOLS, ROOT, U, build_library, fixtures, library, require, view
from manager import Node, driver, settle
from up import ACCEPT, REJECT, HEADER, bridge, poll

REQUIRED_DIAL = 15


# Bind only the extra observations and competing-branch fixture.
def extra(path, adapter, level):
    lib = build_library(path, Path(__file__).with_suffix(".xlls"), [], level=level,
                        libraries=(adapter.resolve(),))
    ptr = c.c_void_p
    lib.rx_generation.argtypes = [ptr, U]
    lib.rx_generation.restype = U
    lib.rx_admitted.argtypes = [ptr, ptr]
    lib.rx_admitted.restype = U
    # Keep both the token and the underlying handle at their native width.
    for name, args in (("refresh", [ptr]), ("sibling", [ptr, ptr]), ("selected", [ptr, U, ptr])):
        fn = getattr(lib, "rx_"+name)
        fn.argtypes = args
        fn.restype = c.c_bool
    return lib


# Never accelerate the application clock relative to the transport clock.
def now(start):
    return 200 + int((time.monotonic()-start)*1000)


# Neither a protocol index nor a pinned peer alone authorizes maintenance.
def refuse_profiles(image, records):
    own, peer = records[:2]
    # Exercise builder at both indices, reversed standard, evidence and malformed names.
    for names, index in ((PROTOCOLS, 1), (PROTOCOLS[::-1], 0), (PROTOCOLS[::-1], 1),
                         ((b"ragnarox-local/1/" + b"0"*64,), 0), ((b"jamnp-s/1/0123456g",), 0)):
        ep = Endpoint(image, own, [peer], names)
        try:
            require(ep.call(REQUIRED_DIAL, ep.port, index, peer[0]).status == ERROR, "invalid required dial")
        finally:
            ep.shutdown()


# Exchange complete CE 128 pages on an off-grid pair in both directions.
def exchange(nodes, lib, probe, start):
    left, right = nodes[0], nodes[3]
    wire = HEADER + bytes(7)
    pair = {left.key: right.key, right.key: left.key}
    pending = set(pair)
    # Both directions must be available before any new application traffic.
    for n in (left, right):
        require(lib.rx_fetch(n.owner, c.byref(view(pair[n.key]))), "idle off-grid fetch")
    deadline = time.monotonic() + 5
    # Bound the time for both responses to arrive.
    while pending:
        require(time.monotonic() < deadline, "idle exchange deadline")
        # Service all six managers so unrelated idle generations stay live.
        for n in nodes:
            event = poll(lib, n, now(start), 50, True)
            # Only complete frames have a token to consume.
            if not event:
                continue
            peer, token, kind, response, _, body = event
            require(kind == 128 and pair.get(n.key) == peer, "unexpected idle traffic")
            # Verify the selected child and consume each response once.
            if response:
                require(n.key in pending and body == wire and lib.rx_ack(n.owner, token, ACCEPT), "idle reply")
                pending.remove(n.key)
            # Serve the request from the other peer with the selected child.
            else:
                require(probe.rx_selected(n.owner, token, c.byref(view(wire))), "idle request")


# Require either stable maintained generations or complete generic reconnection.
def quiet(nodes, lib, probe, start, level, maintain):
    edges = {(a.key, b.key) for i, a in enumerate(nodes) for j, b in enumerate(nodes)
             if i != j and (i//2 == j//2 or i%2 == j%2)}
    pins = [(n, i, peer) for n in nodes for i, peer in enumerate(k for k in n.ports if k != n.key)]
    original = {(n.key, k): n.links[k][0] for n, i, k in pins}
    # The manager has connected, but the session has yet to reconcile any lane.
    for n, i, k in pins:
        require(not probe.rx_admitted(n.owner, c.byref(view(k))), "unreconciled parent")
    disconnected = exchanged = False
    losses, seen, again = {}, set(), set()
    idle = None
    # Keep servicing the provider while the entire grid is application-idle.
    while True:
        t = now(start)
        require(t < 50200, ("idle deadline", len(losses), len(seen), len(again)))
        # Every listener receives equal service independent of handshake progress.
        for n in nodes:
            event = poll(lib, n, t, 50)
            # A recovered greeting must use the refreshed snapshot.
            if event:
                peer, token, hello, body = event
                edge = n.key, peer
                require(hello and edge in edges and lib.rx_ack(n.owner, token, ACCEPT), "unexpected notice")
                # Initial greetings carry no descendants.
                if idle is None:
                    require(body == bytes(37), "initial greeting")
                    seen.add(edge)
                # No old greeting can masquerade as reconnect delivery.
                else:
                    require(edge in losses and body == bytes(36)+b"\1\1"+bytes(31)+b"\1\0\0\0", "stale snapshot")
                    again.add(edge)
        # Observe both perspectives without initiating any new traffic.
        for n, i, k in pins:
            key = n.key, k
            handle = probe.rx_generation(n.owner, i)
            admitted = probe.rx_admitted(n.owner, c.byref(view(k)))
            require(admitted in (0, handle), "stale session generation")
            # A disconnected parent cannot identify a live session.
            if not handle:
                require(not admitted, "disconnected peer")
                disconnected = True
            # A live session keeps the same generation across stream operations.
            if idle is not None and key not in losses and handle == original[key]:
                require(admitted == handle, "unstable live generation")
            # Record the first lost generation even if replacement is immediate.
            if handle != original[key]:
                require(not maintain, "lost maintained parent")
                require(idle is not None, "unstable startup")
                losses.setdefault(key, t-idle)
        # The next greeting changes locally without sending a keepalive.
        if idle is None and seen == edges:
            idle = t
            # Copy the new snapshot without touching any stream.
            for n in nodes:
                require(probe.rx_refresh(n.owner), "refresh")
        # Exercise the former client/server idle gap, leaving the other links quiet.
        if maintain and idle is not None and t-idle >= 30000 and not exchanged:
            require(t-idle < 33000, "missed idle window")
            exchange(nodes, lib, probe, start)
            exchanged = True
        # The remaining idle parents must survive both adjusted timers.
        if maintain and exchanged and t-idle >= 35000:
            require(not losses and not again and not disconnected, "maintained churn")
            print(level, "retained", len(original), "directions and delivered both pages", flush=True)
            return original, pins
        # Cover the full nominal timeout and both role-specific adjustments.
        if idle is not None and t-idle >= 35000 and len(losses) == 30 and again == edges:
            current = {(n.key, k): probe.rx_generation(n.owner, i) for n, i, k in pins}
            # A partial mesh cannot prove recovery on non-grid links.
            if all(current.values()) and all(probe.rx_admitted(n.owner, c.byref(view(k))) == current[n.key, k]
                                             for n, i, k in pins):
                break
        time.sleep(0.005)
    require(disconnected, "no disconnect observed")
    # Include peers outside the greeting grid and keys absent from the roster.
    for n, i, k in pins:
        require(current[n.key, k] != original[n.key, k], "reused parent")
        require(not probe.rx_admitted(n.owner, c.byref(view(n.key))), "self admitted")
    first = min(losses.values())
    require(first >= 27000, "premature loss")
    print(level, "first idle loss ms", first, "last", max(losses.values()), "renewed", len(again), flush=True)
    return current, pins


# Reject only the unserviceable stream and continue a valid peer's request.
def siblings(nodes, lib, probe, start, current, pins):
    bad, server, good = nodes[:3]
    target = c.byref(view(server.key))
    wire = HEADER + bytes(7)
    require(probe.rx_sibling(bad.owner, target), "sibling request")
    require(lib.rx_fetch(good.owner, target), "independent request")
    require(lib.rx_announce(server.owner, c.byref(view(HEADER))) == 3, "reannounce")
    refused = delivered = False
    notices = set()
    deadline = time.monotonic()+8
    # A rejected sibling cannot block the valid peer or close a parent.
    while not (refused and delivered and len(notices) == 3 and not lib.rx_pending_page(bad.owner, target)):
        require(time.monotonic() < deadline, "sibling deadline")
        # Drive all six participants even after the first rejection.
        # Service all six managers so unrelated idle generations stay live.
        for n in nodes:
            event = poll(lib, n, now(start), 50, True)
            # A partial stream has no actionable request.
            if not event:
                continue
            peer, token, kind, response, request, body = event
            # Every neighbouring peer must still receive the new announcement.
            if kind == 0:
                require(peer == server.key and body == HEADER+bytes(36), "announcement")
                require(lib.rx_ack(n.owner, token, ACCEPT), "announcement ack")
                notices.add(n.key)
            # The off-branch request receives reset, never a successful empty response.
            elif response:
                require(n is good and body == wire and not delivered, "unexpected response")
                require(lib.rx_ack(n.owner, token, ACCEPT), "reply ack")
                delivered = True
            # Both queries must reach the same selected chain.
            else:
                require(n is server and kind == 128, "unexpected request")
                ok = probe.rx_selected(n.owner, token, c.byref(view(wire)))
                # The synthetic sibling is known but off the selected path.
                if peer == bad.key:
                    require(not ok and not refused and lib.rx_ack(n.owner, token, REJECT), "reject sibling")
                    refused = True
                # The unrelated peer still receives the selected child.
                else:
                    require(ok and peer == good.key, "serve valid branch")
    require(current == {(n.key, k): probe.rx_generation(n.owner, i) for n, i, k in pins}, "lost parent")


# Use the same public pins and actual provider as the node.
def run(path, adapter, records, stack, level, maintain):
    image = library(path, adapter, level)
    # Keep the three linked fixture images independent.
    for name in ("manager", "standard", "idle"):
        (path/name).mkdir()
    mgr = driver(path/"manager", adapter, level)
    lib = bridge(path/"standard", adapter, level)
    probe = extra(path/"idle", adapter, level)
    # Only the native maintained control requires the additional operation.
    if maintain:
        refuse_profiles(image, records)
    eps = []
    # Bind all listeners before publishing their ports.
    for own in records:
        ep = Endpoint(image, own, [r for r in records if r != own], PROTOCOLS[:1])
        stack.callback(ep.shutdown)
        eps.append(ep)
    ports = {r[0]: ep.port for r, ep in zip(records, eps)}
    nodes = [Node(mgr, ep, k, ports, lib.rx_session_size()) for k, ep in zip(ports, eps)]
    sets = [list(ports)]*3
    # Post all accepts before consuming any packet.
    for node in nodes:
        require(node.roster(sets, 100) and lib.rx_snapshot(node.owner), "init")
        # Generic managers stay on Dial even with a standard protocol and valid pins.
        if maintain:
            require(mgr.rx_maintain(node.owner), "enable maintenance")
        node.step(100, 5, False)
    settle(nodes, sets, 200)
    start = time.monotonic()
    current, pins = quiet(nodes, lib, probe, start, level, maintain)
    siblings(nodes, lib, probe, start, current, pins)


# Allocate independent sockets and clocks for each native build.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    parser.add_argument("--maintain", action="store_true", help="require stable validator links across idle")
    args = parser.parse_args()
    records = fixtures(args.identities, range(6))
    # Never carry a socket or timer between optimization levels.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT/"build") as directory, ExitStack() as stack:
            run(Path(directory), args.adapter, records, stack, level, args.maintain)
            print(level, "idle and sibling rejection passed", flush=True)


# Imports must not start a listener.
if __name__ == "__main__":
    main()
