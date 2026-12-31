# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise Tiny UP 0 scheduling with public pins and structural header fixtures."""

import argparse
from contextlib import ExitStack
import ctypes as c
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from adapter import (Endpoint, PROTOCOLS, PUMP, ROOT, U, View,
                     build_library, fixtures, library, require, view)
from manager import Node, driver

ACCEPT, DEFER, REJECT = range(3)
HEADER = bytes(96) + b"\1" + bytes(200)


# Bind the event and decision API independently of the connection fixture.
def bridge(path, adapter, level):
    lib = build_library(path, Path(__file__).with_suffix(".xlls"), [], level=level,
                        libraries=(adapter.resolve(),))
    ptr = c.c_void_p
    lib.rx_session_size.restype = U
    lib.rx_announce.argtypes = [ptr, ptr]
    lib.rx_announce.restype = U
    # Carry every token at full width through the borrowed-event ABI.
    for name, args in (("embedded", [ptr]), ("snapshot", [ptr]), ("next", [ptr, ptr, U, U, ptr, ptr, ptr, ptr]),
                       ("ack", [ptr, U, c.c_uint8])):
        fn = getattr(lib, "rx_" + name)
        fn.argtypes = args
        fn.restype = c.c_bool
    return lib


# Copy the event before giving another operation access to session storage.
def poll(lib, node, now, budget):
    peer, body, token, hello = View(), View(), U(), c.c_bool()
    node.ep.ready(PUMP)
    require(lib.rx_next(node.owner, c.byref(node.ep.owner), now, budget, c.byref(peer),
                        c.byref(body), c.byref(token), c.byref(hello)), "session step")
    # Most turns have only transport progress and no message.
    if token.value:
        require(peer.size == 32 and 0 < body.size <= 16384, "borrowed span")
        return (c.string_at(peer.data, peer.size), token.value, hello.value, c.string_at(body.data, body.size))


# Keep an independent expected set for every directed Tiny grid edge.
def exercise(lib, nodes):
    edges = {(node.key, peer.key) for i, node in enumerate(nodes) for j, peer in enumerate(nodes)
             if i != j and (i//2 == j//2 or i%2 == j%2)}
    seen = set()
    retained = {}
    deadline = time.monotonic() + 10
    # Defer every greeting once and compare token and bytes on redelivery.
    while seen != edges:
        require(time.monotonic() < deadline, "greeting deadline")
        # A budget of one forces all polling phases onto separate calls.
        for node in nodes:
            event = poll(lib, node, 100, 1)
            # Other peers must still receive a turn when one has no input.
            if not event:
                continue
            peer, token, hello, body = event
            edge = (node.key, peer)
            require(edge in edges - seen and hello and body == bytes(37), "greeting")
            require(not lib.rx_ack(node.owner, token, 3), "invalid decision")
            # Leave ownership with the network on the first delivery.
            if edge not in retained:
                require(lib.rx_ack(node.owner, token, DEFER), "defer")
                retained[edge] = event
                continue
            require(retained[edge] == event, "changed deferred greeting")
            require(lib.rx_ack(node.owner, token, ACCEPT), "accept")
            require(not lib.rx_ack(node.owner, token, ACCEPT), "double accept")
            seen.add(edge)
    # Stage one exact synthetic accepted header per neighbour.
    for node in nodes:
        require(lib.rx_announce(node.owner, c.byref(view(HEADER))) == 3, "announcement grid")
        require(lib.rx_announce(node.owner, c.byref(view(HEADER))) == 0, "overwrote staged bytes")
    seen.clear()
    deadline = time.monotonic() + 10
    # Each recipient must see every adjacent sender exactly once.
    while seen != edges:
        require(time.monotonic() < deadline, "announcement deadline")
        # Exercise larger budgets while preserving the single-event boundary.
        for node in nodes:
            event = poll(lib, node, 200, 30)
            # Wait for the complete announcement before admitting it.
            if not event:
                continue
            peer, token, hello, body = event
            edge = (node.key, peer)
            require(edge in edges - seen and not hello and body == HEADER + bytes(36), "notice")
            require(lib.rx_ack(node.owner, token, ACCEPT), "accepted notice")
            seen.add(edge)


    # Send malformed headers to one node's neighbours while others make progress.
    broken = nodes[0]
    for node in nodes:
        payload = b"bad" if node is broken else HEADER
        require(lib.rx_announce(node.owner, c.byref(view(payload))) == 3, "second grid")
    restarted = {edge for edge in edges if broken.key in edge}
    healthy = edges - restarted
    greeted, notices = set(), set()
    deadline = time.monotonic() + 10
    # Malformed announcements must never reach the application boundary.
    while greeted != restarted or notices != healthy:
        require(time.monotonic() < deadline, "stream replacement deadline")
        # No stream can prevent delivery from a different neighbour.
        for node in nodes:
            event = poll(lib, node, 300, 30)
            # Other links remain schedulable after a failed parser.
            if not event:
                continue
            peer, token, hello, body = event
            edge = (node.key, peer)
            # Both directions must start again with a fresh greeting.
            if hello:
                require(edge in restarted and body == bytes(37), "unexpected replacement")
                greeted.add(edge)
            # A response to an invalid sender may already be in flight.
            else:
                require(peer != broken.key and body == HEADER + bytes(36), "invalid notice")
                # Only healthy edges are guaranteed delivery during resets.
                if edge in healthy:
                    notices.add(edge)
            require(lib.rx_ack(node.owner, token, ACCEPT), "recovery decision")


    # Keep one delivery deferred across the full timeout and reject a second.
    require(lib.rx_announce(broken.owner, c.byref(view(HEADER))) == 3, "recovered grid")
    received = set()
    retained = None
    deadline = time.monotonic() + 10
    # Hold the decision independently of socket and stream progress.
    while len(received) < 3:
        require(time.monotonic() < deadline, "post-recovery delivery")
        # Each peer makes its own decision for the same announcement.
        for node in nodes:
            event = poll(lib, node, 400, 30)
            # Ignore pending turns while collecting the last three deliveries.
            if not event:
                continue
            peer, token, hello, body = event
            # Rejection may already have caused a fresh greeting.
            if hello:
                require(lib.rx_ack(node.owner, token, ACCEPT), "new greeting")
                continue
            require(peer == broken.key and body == HEADER + bytes(36), "recovered announcement")
            # Redelivery must never change ownership of deferred data.
            if retained is None or retained[0] is node:
                retained = retained or (node, token)
                require(retained == (node, token) and lib.rx_ack(node.owner, token, DEFER), "held token")
            # Let the second peer refuse the body without stalling the third.
            else:
                decision = REJECT if len(received) == 1 else ACCEPT
                require(lib.rx_ack(node.owner, token, decision), "independent decision")
            received.add(node.key)
    owner, token = retained
    # A deferred message expires even if the caller stops pumping its neighbours.
    require(not poll(lib, owner, 5400, 30), "expired token delivered")
    require(not lib.rx_ack(owner.owner, token, ACCEPT), "expired token accepted")


# Run against the same real provider at both optimization levels.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    args = parser.parse_args()
    records = fixtures(args.identities, range(6))
    # Each run owns fresh sockets and session memory.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT / "build") as directory, ExitStack() as stack:
            path = Path(directory)
            image = library(path, args.adapter, level)
            (path / "manager").mkdir()
            (path / "up").mkdir()
            mgr = driver(path / "manager", args.adapter, level)
            lib = bridge(path / "up", args.adapter, level)
            endpoints = []
            # Bind every ephemeral listener before pinning metadata.
            for own in records:
                ep = Endpoint(image, own, [r for r in records if r != own], PROTOCOLS[:1])
                stack.callback(ep.shutdown)
                endpoints.append(ep)
            ports = {r[0]: ep.port for r, ep in zip(records, endpoints)}
            # Check the embedded address before sharing the fixture initializer.
            size = lib.rx_session_size()
            require(size >= mgr.rx_manager_size() and lib.rx_embedded((U*((size+7)//8))()), "manager layout")
            nodes = []
            # Initialize each embedded manager and its own snapshot.
            for ep, key in zip(endpoints, ports):
                node = Node(mgr, ep, key, ports, size)
                require(node.roster([list(ports)]*3, 100) and lib.rx_snapshot(node.owner), "session init")
                nodes.append(node)
            exercise(lib, nodes)
            print(level, "UP 0 sessions passed", flush=True)


# Do not open listeners on import.
if __name__ == "__main__":
    main()
