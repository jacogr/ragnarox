# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Drive seven independent Tiny connection owners on real IPv6 loopback sockets."""

import argparse
from contextlib import ExitStack
import ctypes as c
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from adapter import (Endpoint, ERROR, Key, LINK, PROTOCOLS, PUMP, ROOT, U, View,
                     build_library, fixtures, library, require, view)


class Pin(c.Structure):
    """Match the public key and listener supplied by the node configuration."""

    _fields_ = [("key", View), ("port", U)]


# Bind only the fixture calls, keeping the manager opaque to the event consumer.
def driver(path, adapter, level):
    """Build the scheduler and the same provider used to bind each socket."""
    lib = build_library(path, Path(__file__).with_suffix(".xlls"), [], level=level,
                        libraries=(adapter.resolve(),))
    ptr = c.c_void_p
    lib.rx_manager_size.restype = U
    # Keep host integers full-width even for intentionally invalid timestamps.
    for name, args in (("maintain", [ptr]), ("init", [ptr, ptr, ptr, U]), ("roster", [ptr, ptr, ptr, c.c_uint32, U, U]),
                       ("drop", [ptr, ptr, ptr, U]), ("step", [ptr, ptr, U, U, ptr, ptr])):
        fn = getattr(lib, "rx_" + name)
        fn.argtypes = args
        fn.restype = c.c_bool
    lib.rx_pending.argtypes = [ptr, c.c_bool]
    lib.rx_pending.restype = U
    return lib


# Generate metadata separately from the configuration used to pin listeners.
def metadata(port):
    """Encode the standard IPv6 literal and the little-endian UDP port."""
    return bytes(15) + b"\1" + port.to_bytes(2, "little") + bytes(110)


# Compute dial preference independently of the xllc byte comparison.
def prefers(a, b):
    """Compare keys lexicographically with the final high-bit adjustment."""
    return (a < b) ^ bool((a[31] ^ b[31]) & 128)


# A node retains only public events and its own caller-allocated handles.
class Node:
    """Keep the live peer table independently of the implementation."""

    # Allocate stable storage and release the temporary pin map immediately.
    def __init__(self, lib, endpoint, key, ports, size=0, owner=None):
        self.lib, self.ep, self.key, self.ports = lib, endpoint, key, ports
        self.links = {}
        self.owner = owner if owner is not None else (U * (((size or lib.rx_manager_size())+7)//8))()
        pins = [Pin(view(k), port) for k, port in ports.items() if k != key]
        array = Pin * len(pins)
        # Reject ambiguous identities and endpoints without consuming the owner.
        for bad in (pins[0], Pin(pins[-1].key, pins[0].port), Pin(view(key), pins[-1].port)):
            require(not lib.rx_init(self.owner, c.byref(view(key)), array(*pins[:-1], bad), len(pins)), "bad pin")
        require(lib.rx_init(self.owner, c.byref(view(key)), array(*pins), len(pins)), "init")

    # Model the three ordered chapters as borrowed views of one accepted state.
    def roster(self, sets, now, slot=0, finalized=1, corrupt=None):
        keys = sum(sets, [])
        addresses = [metadata(self.ports[k]) for k in keys]
        # Replace a single remote destination without touching its pin.
        if corrupt is not None:
            addresses[next(i for i, key in enumerate(keys) if key != self.key)] = corrupt
        return self.lib.rx_roster(self.owner, (View*18)(*map(view, keys)),
                                  (View*18)(*map(view, addresses)), slot, finalized, now)

    # Pump once per turn unless deliberately withholding transport progress.
    def step(self, now, budget, pump=True):
        result, peer = (U*6)(), Key()
        # A caller may independently advance its clock between socket pumps.
        if pump:
            self.ep.ready(PUMP)
        require(self.lib.rx_step(self.owner, c.byref(self.ep.owner), now, budget, result, peer), "step")
        old, new, initiated, announce, progress, deadline = result
        require(now <= deadline <= now + 10, "wake bound")
        # No link mutation is implied by posting an accept or starting a dial.
        if not (old or new):
            return progress
        key = bytes(peer)
        require(progress and deadline == now and key in self.ports and key != self.key, "change")
        require(self.links.get(key, (0,))[0] == old, "missed ownership change")
        # A displaced connection must already be inaccessible.
        if old and old != new:
            require(self.ep.call(LINK, old).status == ERROR, "retained old link")
        # Grid changes reuse a handle while replacement changes its identity.
        if new:
            self.links[key] = (new, initiated, announce)
        # A loss without replacement removes the old generation from the public table.
        else:
            del self.links[key]
        return progress


# Check the actual published graph under a small per-node scheduling budget.
def settle(nodes, sets, now):
    """Require the full graph and independent grid before declaring convergence."""
    deadline = time.monotonic() + 8
    union = set(sum(sets, []))
    expected = {}
    # Use Tiny's width two and compare positions across all three epochs.
    for node in nodes:
        expected[node] = {}
        # Exclude an intentionally stalled listener from this phase.
        for other in nodes:
            a, b = node.key, other.key
            # A configured pin alone confers no membership.
            if a == b or a not in union or b not in union:
                continue
            adjacent = any((s.index(a)//2 == t.index(b)//2 or s.index(a)%2 == t.index(b)%2)
                           if i == j else s.index(a) == t.index(b)
                           for i, s in enumerate(sets) if a in s for j, t in enumerate(sets) if b in t)
            expected[node][b] = (prefers(a, b), adjacent)
    stable = 0
    # Continue past initial convergence to catch late losing-handshake events.
    while stable < 30:
        require(time.monotonic() < deadline, "connection convergence")
        # One turn per endpoint prevents a blocked handshake from monopolizing the caller.
        for node in nodes:
            node.step(now, 3)
        actual = {node: {k: v[1:] for k, v in node.links.items()} for node in nodes}
        stable = stable + 1 if actual == expected else 0


# Exercise caller timing, crossed dials, peer closure and atomic grid migration.
def exercise(lib, image, records, stack, maintain=False):
    """Use the same pinned listeners before and after the roster switch."""
    endpoints = []
    # Bind all listeners before encoding any roster metadata.
    for own in records:
        ep = Endpoint(image, own, [r for r in records if r != own], PROTOCOLS[:1])
        stack.callback(ep.shutdown)
        endpoints.append(ep)
    ports = {r[0]: ep.port for r, ep in zip(records, endpoints)}
    keys = list(ports)
    nodes = [Node(lib, ep, k, ports) for ep, k in zip(endpoints, keys)]
    old, new = [keys[:6]]*3, [keys[1:]]*3
    # Fail closed on malformed snapshots and retain no caller pointers.
    for node in nodes:
        port = next(value for key, value in ports.items() if key != node.key)
        # Isolate a wrong port, truncated metadata and a non-loopback literal.
        for bad in (metadata(0), metadata(node.ep.port), metadata(port)[:-1], b"\1" + metadata(port)[1:]):
            require(not node.roster(old, 100, corrupt=bad), "bad destination")
        require(not node.roster([keys[:5]+[keys[0]]]*3, 100), "duplicate position")
        require(node.roster(old, 100), "initial roster")
        # Repeat crossed dials, stale closes and removal with managed clients.
        if maintain:
            require(lib.rx_maintain(node.owner), "enable maintenance")
        require(not node.roster(old, 100), "second bootstrap")
        require(not node.step(100, 0), "zero budget")
        node.step(100, 1)
        require(lib.rx_pending(node.owner, False) == 1, "one reservation")
        node.step(100, 5)
        require(lib.rx_pending(node.owner, False) == 6, "accept capacity")
        require(not lib.rx_step(node.owner, c.byref(node.ep.owner), 99, 1, (U*6)(), Key()), "clock regression")
    # Freeze all sockets until both sides have started their crossed dials.
    for node in nodes[:6]:
        node.step(5099, 18, False)
        count = sum(prefers(node.key, k) for k in keys[:6] if k != node.key)
        require(lib.rx_pending(node.owner, True) == count, "early fallback")
        node.step(5100, 18, False)
        require(lib.rx_pending(node.owner, True) == 5, "fallback deadline")
    settle(nodes[:5], old, 5100)
    settle(nodes, old, 5100)
    # Drop a real parent and wait for remote loss before the retry interval.
    left, right = nodes[:2]
    former = left.links[right.key][0]
    drop = (left.owner, c.byref(left.ep.owner), c.byref(view(right.key)), former)
    require(lib.rx_drop(*drop), "disconnect")
    del left.links[right.key]
    deadline = time.monotonic() + 5
    # Keep both sockets live while the close packet crosses the wire.
    while left.key in right.links:
        require(time.monotonic() < deadline, "remote close")
        left.step(5100, 18)
        right.step(5100, 18)
    left.step(5349, 18)
    right.step(5349, 18)
    require(not lib.rx_pending(left.owner, True) and not lib.rx_pending(right.owner, True), "retry backoff")
    require(not left.links.get(right.key), "early reconnect")
    settle(nodes, old, 5350)
    require(former != left.links[right.key][0] and not lib.rx_drop(*drop), "stale close")
    # Neither a slot alone nor a finality hint can advance the active epoch.
    for node in nodes:
        require(not node.roster(new, 5350, 12), "grace")
        require(not node.roster(new, 5350, 13, 0), "finality")
        require(not node.roster(new, 5350, 13, corrupt=bytes(128)), "partial transition")
    settle(nodes, old, 5350)
    survivors = {(n.key, k): info[0] for n in nodes[1:] for k, info in n.links.items() if k != keys[0]}
    # Remove one key before advancing its neighbours to exercise actual link loss.
    require(nodes[0].roster(new, 5350, 13), "departing validator")
    deadline = time.monotonic() + 5
    # Leave monotonic retry time frozen while waiting for the actual peer closes.
    while nodes[0].links or any(keys[0] in n.links for n in nodes):
        require(time.monotonic() < deadline, "departed peer")
        # Process the departure on both ends of each affected connection.
        for node in nodes:
            node.step(5350, 18)
    # Retain healthy links and recompute their announcement obligations in place.
    for node in nodes[1:]:
        require(node.roster(new, 5350, 13), "epoch transition")
    settle(nodes, new, 5350)
    # A grid-only change must never tear down a surviving connection.
    for node in nodes[1:6]:
        # Check all retained neighbours, including newly adjacent pairs.
        for key in keys[1:6]:
            # No node owns a connection to itself.
            if node.key != key:
                require(node.links[key][0] == survivors[node.key, key], "replaced healthy link")
    # Freeze all sockets to force one local handshake timeout and backoff.
    first, second = nodes[1:3]
    caller, target = (first, second) if prefers(first.key, second.key) else (second, first)
    current = caller.links[target.key][0]
    require(lib.rx_drop(caller.owner, c.byref(caller.ep.owner), c.byref(view(target.key)), current), "cancel")
    del caller.links[target.key]
    caller.step(5600, 18, False)
    require(lib.rx_pending(caller.owner, True) == 1, "preferred retry")
    caller.step(10599, 18, False)
    require(lib.rx_pending(caller.owner, True) == 1, "early dial timeout")
    caller.step(10600, 18, False)
    require(lib.rx_pending(caller.owner, True) == 0, "expired dial")
    caller.step(10849, 18, False)
    require(lib.rx_pending(caller.owner, True) == 0, "timeout backoff")


# Keep real UDP and transport builds outside routine checks.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    parser.add_argument("--maintain", action="store_true", help="maintain required validator dials")
    args = parser.parse_args()
    records = fixtures(args.identities, range(7))
    # Exercise both lowering levels against the same public identity records.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT / "build") as directory, ExitStack() as stack:
            path = Path(directory)
            image = library(path, args.adapter, level)
            child = path / "manager"
            child.mkdir()
            exercise(driver(child, args.adapter, level), image, records, stack, args.maintain)
            print(level, "connection manager passed", flush=True)


# Imports must leave sockets and the caller's clock untouched.
if __name__ == "__main__":
    main()
