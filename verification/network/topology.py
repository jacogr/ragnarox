# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare grid decisions and exercise crossed dials with public Tiny identities."""

import argparse
from contextlib import ExitStack, closing
import ctypes as c
from itertools import combinations, permutations
from math import isqrt
from pathlib import Path
import tempfile

from pair import Pair, Peer, driver
from adapter import (ROOT, Endpoint, View, U, build_library, fixtures, library, require, view,
                     ACCEPT, DIAL, LINK, CLOSE, CONNECTED, PENDING, Event, wait)

HERE = Path(__file__).resolve().parent


def bridge(out, level):
    """Use a separate native image for the connection policy."""
    lib = build_library(out, HERE / "topology.xlls", [], level=level)
    ptr = c.c_void_p
    lib.rx_hint.argtypes = [c.c_bool, ptr]
    lib.rx_hint.restype = c.c_bool
    lib.rx_relation.argtypes = [ptr, U, ptr, ptr, ptr]
    lib.rx_relation.restype = c.c_bool
    lib.rx_destination.argtypes = [ptr, U]
    lib.rx_destination.restype = U
    lib.rx_transition.argtypes = [c.c_uint32, U]
    lib.rx_transition.restype = c.c_bool
    lib.rx_forward.argtypes = [c.c_bool, c.c_bool]
    lib.rx_forward.restype = c.c_bool
    lib.rx_builder.argtypes = [c.c_bool, c.c_bool, U, ptr]
    lib.rx_builder.restype = c.c_bool
    lib.rx_replacement.argtypes = [c.c_bool, c.c_bool, U, U]
    lib.rx_replacement.restype = c.c_bool
    return lib


def relation(lib, sets, a, b):
    """Compute grid neighborhoods independently using integer square root."""
    n = len(sets[0])
    width = isqrt(n)
    keys = (View * (3*n))(*(view(k) for roster in sets for k in roster))
    result = (c.c_uint8 * 4)()
    require(lib.rx_relation(keys, n, c.byref(view(a)), c.byref(view(b)), result), "relation")
    left = [(i, s.index(a)) for i, s in enumerate(sets) if a in s]
    right = [(i, s.index(b)) for i, s in enumerate(sets) if b in s]
    adjacent = any((x == y if i != j else x // width == y // width or x % width == y % width)
                   for i, x in left for j, y in right)
    preferred = (a[31] > 127) ^ (b[31] > 127) ^ (a < b)
    expected = (bool(left), bool(right), preferred, adjacent or not left or not right)
    require(tuple(result) == expected, "membership or grid")
    return tuple(map(bool, result))


def connect(lib, left, right, a, b, profile):
    """Only dial a configured address after matching both the IPv6 bytes and port."""
    meta = bytes(15) + b"\x01" + right.port.to_bytes(2, "little") + bytes(110)
    port = lib.rx_destination(c.byref(view(meta)), right.port)
    require(port == right.port, "metadata port")
    accept = right.ready(ACCEPT)
    dial = left.ready(DIAL, port, profile, b)

    def poll():
        """Check the negotiated profile and identity at each endpoint."""
        x, y = left.call(LINK, dial), right.call(LINK, accept)
        # One side may finish the handshake before the other.
        if PENDING in (x.status, y.status):
            return Event(PENDING)
        require(x.status == y.status == CONNECTED, "connection")
        require(bytes(x.key) == b and bytes(y.key) == a, "identity")
        require((x.initiator, y.initiator) == (1, 0), "initiator")
        require(x.value == y.value == profile, "profile")
        return x

    event = wait(left, right, poll)
    return dial, accept, event.value


def exercise(lib, image, records, stack):
    """Run two overlapping Tiny schedules and selected Full positions."""
    keys = [record[0] for record in records[:9]]
    old = [keys[0:6], keys[1:7], keys[2:8]]
    new = [keys[1:7], keys[2:8], keys[3:9]]
    checked = 0
    # Compare every directed relation, including validators who join or leave.
    for sets in (old, new):
        # Check each ordering independently.
        for a, b in permutations(keys, 2):
            relation(lib, sets, a, b)
            checked += 1
    # Synthetic position fixtures never enter the transport configuration.
    full = [i.to_bytes(32, "big") for i in range(1, 1024)]
    # Cover the first row boundary and the final Full positions.
    for i, j in ((0, 30), (0, 31), (0, 32), (30, 1022), (991, 1022), (992, 1022)):
        relation(lib, [full]*3, full[i], full[j])
        checked += 1
    a, b = keys[:2]
    preferred = relation(lib, old, a, b)[2]
    left = Endpoint(image, records[0], records[1:2])
    stack.callback(left.shutdown)
    right = Endpoint(image, records[1], records[:1])
    stack.callback(right.shutdown)
    ab, ab_in, _ = connect(lib, left, right, a, b, 0)
    ba, ba_in, _ = connect(lib, right, left, b, a, 0)
    # Replay both local arrival orders against the two live pairs of handles.
    for outbound_first in (True, False):
        require(lib.rx_replacement(preferred, outbound_first, ba_in, ab), "left winner")
        require(lib.rx_replacement(not preferred, outbound_first, ab_in, ba), "right winner")
    winner, loser = ((ab, ab_in), (ba_in, ba)) if preferred else ((ba_in, ba), (ab, ab_in))
    # Retire the same physical connection at both ends.
    for node, handle in zip((left, right), loser, strict=True):
        node.ready(CLOSE, handle)
    # A late loser close cannot invalidate the winner.
    for node, handle in zip((left, right), winner, strict=True):
        require(node.call(LINK, handle).status == CONNECTED, "survivor")
        node.ready(CLOSE, handle)
    # Position zero becomes an outsider in the new epoch.
    require(not relation(lib, new, a, b)[0], "departing validator")
    # Use two distinct guests and keep the first successful reservation live.
    host = Endpoint(image, records[1], [records[0], records[9]])
    stack.callback(host.shutdown)
    guests = [Endpoint(image, records[i], [records[1]]) for i in (0, 9)]
    # Retain both guest endpoints until the reservation checks finish.
    for guest in guests:
        stack.callback(guest.shutdown)
    remaining = U(1)
    held = []
    # The ordinary offer cannot consume the reservation, nor can two builders share it.
    for index, profile, expected in ((0, 0, False), (0, 1, True), (1, 1, False)):
        guest = guests[index]
        dial, accept, negotiated = connect(lib, guest, host, records[9*index][0], b, profile)
        local, remote, _, _ = relation(lib, new, b, records[9*index][0])
        require(local and not remote, "guest membership")
        admitted = lib.rx_builder(local, remote, negotiated, c.byref(remaining))
        require(admitted == expected, "builder capacity")
        # Only the successful claimant remains connected.
        if expected:
            held.append((guest, dial, accept))
        # Close both ends of a rejected guest link.
        else:
            guest.ready(CLOSE, dial)
            host.ready(CLOSE, accept)
    require(remaining.value == 0 and len(held) == 1, "reservation accounting")
    guest, dial, accept = held.pop()
    require(host.call(LINK, accept).status == CONNECTED, "displaced builder")
    guest.ready(CLOSE, dial)
    host.ready(CLOSE, accept)
    return checked


def grid(lib, image, driver_lib, records, stack):
    """Relay a known header, then extend the live grid at the epoch boundary."""
    keys = [x[0] for x in records]
    records = records[:7]
    sets = [keys[:6]] * 3
    updated = sets[1:] + [[keys[i] for i in (3, 1, 2, 6, 4, 5)]]
    peers = []
    # Configure the joining key up front, leaving its links dormant until transition.
    for i, own in enumerate(records):
        node = Peer(image, driver_lib, own, records[:i] + records[i+1:], bytes(range(32)))
        stack.callback(node.shutdown)
        peers.append(node)
    links, edges = {}, {}
    hello = bytes(37)
    # A structurally valid synthetic slot-one header has no membership marks.
    notice = bytes(96) + b"\x01" + bytes(200) + bytes(36)
    # Authenticate each pair before deciding whether to open UP 0.
    for i, j in combinations(range(6), 2):
        a, b = peers[i], peers[j]
        _, _, preferred, neighbors = relation(lib, sets, a.key, b.key)
        src, dst = (i, j) if preferred else (j, i)
        link = stack.enter_context(closing(Pair(driver_lib, peers[src], peers[dst])))
        links[src, dst] = link
        require(lib.rx_forward(neighbors, False) == neighbors, "off-grid forward")
        # Only the preferred initiator opens a persistent stream on grid edges.
        if neighbors:
            forward, reverse = link.handshake(hello, hello)
            # Both peers must accept the same anchor.
            for received in (forward, reverse):
                require(received == hello and lib.rx_hint(True, c.byref(view(received))), "handshake")
            edges[src, dst] = link
    require(len(edges) == 9, "Tiny grid width")
    # Independent row and column expectations over the fixed six positions.
    expected = {(i, j) for i, j in combinations(range(6), 2) if i//2 == j//2 or i%2 == j%2}
    require({tuple(sorted(edge)) for edge in edges} == expected, "wrong grid")
    reached = {0}
    delivered = set()
    # Model independent local validation by exact match to the preloaded fixture.
    while len(reached) < 6:
        before = set(reached)
        # Each edge can deliver at most once in this round.
        for (src, dst), link in edges.items():
            # Only a previously reached endpoint can originate this round.
            if (src in before) == (dst in before):
                continue
            request = src in before
            require(lib.rx_forward(True, False), "unseen child")
            received = link.transfer(request, notice)
            require(received == notice and lib.rx_hint(False, c.byref(view(received))), "announcement")
            reached.add(dst if request else src)
            delivered.add((src, dst))
            require(not lib.rx_forward(True, True), "duplicate child")
        require(before < reached, "disconnected grid")
    # Peers reached independently still announce to one another.
    for edge in edges.keys() - delivered:
        require(edges[edge].transfer(True, notice) == notice, "remaining edge")
        require(not lib.rx_forward(True, True), "redundant reply")
    # Keep every connection alive while a new member and new adjacency become eligible.
    edge = next(pair for pair in links if set(pair) == {0, 3})
    require(edge not in edges, "premature stream")
    # Test each missing prerequisite before applying both together.
    for slot, finalized, expected_change in ((12, 1, False), (13, 0, False), (13, 1, True)):
        active = updated if lib.rx_transition(slot, finalized) else sets
        member = relation(lib, active, keys[0], keys[6])[1]
        adjacent = relation(lib, active, keys[0], keys[3])[3]
        require(member == adjacent == expected_change, "epoch handover")
        # Both negative cases leave all fifteen connections and nine streams intact.
        if not member:
            require(len(links) == 15 and len(edges) == 9, "early handover")
            continue
        anchor = bytes(32) + (12).to_bytes(4, "little")
        greeting = anchor + bytes(1)
        child = bytes(96) + b"\x0d" + bytes(200) + anchor
        # Add the incoming validator and adjust the grid on retained links.
        for i, j in combinations(range(7), 2):
            a, b = peers[i], peers[j]
            local, remote, preferred, grid_edge = relation(lib, active, a.key, b.key)
            require(local and remote, "required peer")
            src, dst = pair = (i, j) if preferred else (j, i)
            # Existing authenticated pairs remain connected across the transition.
            if pair not in links:
                require(j == 6, "missing existing connection")
                links[pair] = stack.enter_context(closing(Pair(driver_lib, peers[src], peers[dst])))
            # This schedule retains both previous rosters and every old adjacency.
            if not grid_edge:
                require(pair not in edges, "stale edge")
                continue
            link = links[pair]
            # Exchange the new finalized anchor only on freshly opened streams.
            if pair not in edges:
                require(link.handshake(greeting, greeting) == (greeting, greeting), "new grid handshake")
                edges[pair] = link
            require(lib.rx_forward(grid_edge, False), "new grid forwarding")
            received = link.transfer(True, child)
            require(received == child and lib.rx_hint(False, c.byref(view(received))), "new child")
        require(len(links) == 21 and len(edges) == 15 and edge in edges, "incomplete handover")
    return len(edges)


def main():
    """Run separately at both optimization levels with no external dialing."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    args = parser.parse_args()
    records = fixtures(args.identities, range(10))
    # Keep images and connection owners alive until all checks complete.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory, ExitStack() as stack:
            out = Path(directory)
            (out / "policy").mkdir()
            lib = bridge(out / "policy", level)
            image = library(out, args.adapter, level)
            (out / "pair").mkdir()
            count = grid(lib, image, driver(out / "pair", args.adapter, level), records, stack)
            checked = exercise(lib, image, records, stack)
            print(level, f"15 → 21 links, 9 → {count} grid streams, {checked} relations, crossed dials, builder seats")


# Keep all networking opt-in.
if __name__ == "__main__":
    main()
