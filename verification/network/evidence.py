# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise separate local evidence and standard listeners with public Tiny pins."""

import argparse
from contextlib import ExitStack
import ctypes as c
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from adapter import (ACCEPT as RESERVE, CLOSED, DIAL, LINK, Endpoint, PORT, wait, PROTOCOLS, PUMP, ROOT, U, View, build_library,
                     config, ed25519, fixtures, library, require, view)
from manager import Node, driver, settle
from up import ACCEPT, DEFER, REJECT, bridge, poll

GENESIS = bytes.fromhex("01234567") + bytes(28)


# Retain the full token width while testing the independent local owner.
def build(path, adapter, level):
    lib = build_library(path, Path(__file__).with_suffix(".xlls"), [], level=level,
                        libraries=(adapter.resolve(),))
    ptr = c.c_void_p
    lib.rx_local_size.restype = U
    lib.rx_local_generation.argtypes = [ptr, ptr]
    lib.rx_local_generation.restype = U
    lib.rx_local_ticket.argtypes = [ptr, ptr]
    lib.rx_local_ticket.restype = U
    lib.rx_local_accepted.argtypes = [ptr, ptr, U]
    lib.rx_local_accepted.restype = c.c_bool
    # Use the same signatures for every optimization level.
    for name, args in (("bind", [ptr]*4), ("step", [ptr, ptr, U] + [ptr]*4),
                       ("send", [ptr, ptr, c.c_uint8, ptr]), ("ack", [ptr, U, c.c_uint8]),
                       ("pending", [ptr, ptr]), ("cancel", [ptr, ptr])):
        fn = getattr(lib, "rx_local_" + name)
        fn.argtypes = args
        fn.restype = c.c_bool
    return lib


class Local(Endpoint):
    """Use the session binder to enforce a single local ALPN before QUIC."""

    # Retain exactly one address for the manager and local stream owner.
    def __init__(self, image, lib, own, peers, genesis_hash=GENESIS):
        self.image = image
        self.owner = c.c_void_p()
        self.session = (U*((lib.rx_local_size()+7)//8))()
        genesis = c.byref(view(genesis_hash))
        name = b"ragnarox-local/1/" + genesis_hash.hex().encode()
        # Exercise a different valid genesis as well as a malformed digest.
        other = name[:-1] + (b"1" if name.endswith(b"0") else b"0")
        # Reject the standard endpoint, a fallback list and either wrong binding.
        for names in (PROTOCOLS[:1], (name, PROTOCOLS[0]), (other,), (name[:-1] + b"z",)):
            bad = config(own, peers, names)
            require(not lib.rx_local_bind(self.session, c.byref(self.owner), c.byref(bad), genesis), "wrong ALPN")
            require(not self.owner.value, "leaked endpoint")
        cfg = config(own, peers, (name,))
        require(lib.rx_local_bind(self.session, c.byref(self.owner), c.byref(cfg), genesis), "local bind")
        self.port = self.ready(PORT)


# Copy only complete evidence events before the next caller turn.
def receive(lib, node, now=200, wrong=None):
    peer, body, token, kind = View(), View(), U(), c.c_uint8()
    ep = wrong or node.ep
    ep.ready(PUMP)
    ok = lib.rx_local_step(node.owner, c.byref(ep.owner), now, c.byref(peer), c.byref(token),
                           c.byref(kind), c.byref(body))
    require(ok == (wrong is None), "endpoint ownership")
    # Partial transfers must not expose any data.
    if token.value:
        require(peer.size == 32 and 0 < body.size <= 65536, "event bounds")
        return token.value, c.string_at(peer.data, 32), kind.value, c.string_at(body.data, body.size)


# Use exact independent payloads so ordering or link mixups are visible.
def send(lib, source, target, kind, packet):
    return lib.rx_local_send(source.owner, c.byref(view(target.key)), kind, c.byref(view(packet)))


# Exercise simultaneous one-way traffic while the standard grid converges.
def traffic(lib, standard, nodes, grid):
    a, b = nodes[:2]
    key = c.byref(view(b.key))
    receive(lib, a, wrong=grid[0].ep)
    # First reconcile each application lane with the manager's published links.
    for node in nodes:
        require(not receive(lib, node), "unsolicited local event")
    # Admission must not reserve any bytes for unsupported or oversized requests.
    for kind, body in ((0, b"x"), (128, b"x"), (239, b"x"), (246, b"x"), (241, b""), (241, bytes(65537))):
        require(not send(lib, a, b, kind, body), "bad admission")
    require(send(lib, a, b, 241, b"cancel") and lib.rx_local_cancel(a.owner, key), "queued cancel")
    canceled = lib.rx_local_ticket(a.owner, key)
    require(not lib.rx_local_cancel(a.owner, key) and not receive(lib, a), "double cancel")
    require(canceled and not lib.rx_local_accepted(a.owner, key, canceled), "canceled receipt")
    expected = {}
    # Force multi-chunk reads and cover all six reserved kinds in one ring.
    for i, source in enumerate(nodes):
        target = nodes[(i+1) % 6]
        packet = bytes([i])*65536
        require(send(lib, source, target, 240+i, packet), "queue")
        require(not send(lib, source, target, 241, b"overwrite"), "queue overflow")
        expected[target.key] = source.key, 240+i, packet
    held = {}
    greeted = set()
    deadline = time.monotonic()+12
    # Keep one local packet deferred until all other peers and UP 0 progress.
    while expected or len(greeted) < 18:
        require(time.monotonic() < deadline, ("concurrent deadline", len(greeted), len(expected)))
        # Pump both independent endpoint sets on the same thread.
        for node, client in zip(nodes, grid):
            up = poll(standard, client, 200, 50)
            # Every standard delivery is a unique UP greeting.
            if up:
                require(up[2] and (client.key, up[0]) not in greeted, "standard greeting")
                require(standard.rx_ack(client.owner, up[1], ACCEPT), "greeting decision")
                greeted.add((client.key, up[0]))
            event = receive(lib, node)
            # A pending packet does not block the rest of the ring.
            if not event:
                continue
            require(expected.get(node.key) == event[1:], "wrong packet")
            token = event[0]
            require(held.setdefault(node.key, token) == token, "changed token")
            # Keep the vote private until the other senders have progressed.
            if node is nodes[2] and (len(expected) > 1 or len(greeted) < 18):
                require(lib.rx_local_ack(node.owner, token, DEFER), "defer")
                continue
            decision = REJECT if node is a else ACCEPT
            require(lib.rx_local_ack(node.owner, token, decision), "decision")
            require(not lib.rx_local_ack(node.owner, token, ACCEPT), "token replay")
            del expected[node.key]
    # Drain both the successful and rejected directions without redelivery.
    while any(lib.rx_local_pending(n.owner, c.byref(view(nodes[(i+1)%6].key))) for i, n in enumerate(nodes)):
        require(time.monotonic() < deadline, "retirement deadline")
        # Local responses contain no frame or application event.
        for node in nodes:
            require(not receive(lib, node), "duplicate local event")
    # Only the rejected packet must lack a positive FIN.
    for i, node in enumerate(nodes):
        peer = c.byref(view(nodes[(i+1)%6].key))
        ticket = lib.rx_local_ticket(node.owner, peer)
        require(lib.rx_local_accepted(node.owner, peer, ticket) == (i != 5), "rejection counted as FIN")
    # Deliver a second packet on a recently used link and leave it deferred.
    source, receiver = nodes[2:4]
    require(send(lib, source, receiver, 243, b"catchup"), "second catchup")
    incoming = None
    deadline = time.monotonic()+8
    # A previous response FIN can still be awaiting acknowledgment.
    while not incoming:
        require(time.monotonic() < deadline, "second delivery deadline")
        require(not receive(lib, source), "unsolicited reply")
        incoming = receive(lib, receiver)
    require(incoming[1:] == (source.key, 243, b"catchup"), "second packet")
    require(lib.rx_local_ack(receiver.owner, incoming[0], DEFER), "deferred catchup")
    require(receive(lib, receiver, 5199) == incoming, "premature expiry")
    require(not receive(lib, receiver, 5200), "late delivery")
    require(not lib.rx_local_ack(receiver.owner, incoming[0], ACCEPT), "expired token")
    # Leave an outbound operation unpolled through its absolute expiry.
    require(send(lib, a, b, 243, b"catchup"), "expiry setup")
    expired = lib.rx_local_ticket(a.owner, key)
    require(not receive(lib, a) and not receive(lib, a, 5200), "expiry")
    require(not lib.rx_local_pending(a.owner, key), "expired queue")
    require(expired and not lib.rx_local_accepted(a.owner, key, expired), "expired receipt")
    # Disconnect during a live transfer and check that another pin cannot inherit it.
    require(send(lib, a, b, 242, b"commit"), "disconnect setup")
    require(not receive(lib, a, 5200), "open")
    handle = a.links[b.key][0]
    require(lib.rx_local_generation(a.owner, key) == handle, "active generation")
    require(a.lib.rx_drop(a.owner, c.byref(a.ep.owner), key, handle), "drop")
    require(not lib.rx_local_generation(a.owner, key), "stale generation")
    require(not lib.rx_local_pending(a.owner, key), "stale queue")
    require(not send(lib, a, b, 243, b"old generation"), "disconnected send")
    require(not receive(lib, a, 5200), "disconnected event")


# Reproduce the lagging recipients in a six-validator two-phase fanout.
def delivery(lib, nodes):
    edges = [(i, j) for j in (1, 5) for i in ((0, 2) if j == 1 else (0, 2, 3, 4))]
    # Sign each test statement once, even when two peers need the same bytes.
    packets = {}
    for i in (0, 2, 3, 4):
        # Distinguish the opaque transport payloads from actual consensus votes.
        for phase in (1, 2):
            raw = b"fixture delivery" + bytes([i, phase])
            packets[i, phase] = raw + ed25519(1, raw, first=i)[1]
    queues = {edge: [1, 2] for edge in edges}
    owners = {n.key: i for i, n in enumerate(nodes)}
    outstanding, attempts, admitted, prior = {}, {}, {}, {}
    deferred = dropped = late = False
    start = time.monotonic()
    # Do not let a later phase supersede a retained first-phase packet.
    while any(queues.values()):
        now = 5200 + int((time.monotonic()-start)*1000)
        require(now < 20200, ("delivery deadline", queues, outstanding))
        # One turn per listener lets all unaffected links progress.
        for j, node in enumerate(nodes):
            event = receive(lib, node, now)
            # Backpressure is independent for every authenticated sender.
            if not event:
                continue
            token, peer, kind, packet = event
            i = owners[peer]
            edge = i, j
            require(kind == 241 and edge in outstanding, "unrelated vote")
            phase = queues[edge][0]
            key = i, j, phase
            require(packet == packets[i, phase], "re-signed or reordered vote")
            # Model a vote arriving before its block while another sender finishes both phases.
            if edge == (2, 1) and (4, 5, 2) not in admitted:
                require(lib.rx_local_ack(node.owner, token, DEFER), "unknown target")
                deferred = True
                continue
            # Admission is idempotent only for byte-identical persisted evidence.
            require(admitted.setdefault(key, packet) == packet, "conflicting retry")
            require(lib.rx_local_ack(node.owner, token, ACCEPT), "accepted vote")
            # Drop the transport after the simulated commit but before the response FIN.
            if key == (0, 5, 1) and not dropped:
                source = nodes[i]
                target = c.byref(view(node.key))
                generation = lib.rx_local_generation(source.owner, target)
                require(source.lib.rx_drop(source.owner, c.byref(source.ep.owner), target, generation), "lost ACK")
                dropped = True
            # Cancel before observing FIN. Its late arrival cannot complete another send.
            if key == (3, 5, 1) and not late:
                require(lib.rx_local_cancel(nodes[i].owner, c.byref(view(node.key))), "late FIN setup")
                late = True
        # The bounded two-entry queues own the signed bytes until positive confirmation.
        for edge, phases in queues.items():
            i, j = edge
            owner = nodes[i].owner
            peer = c.byref(view(nodes[j].key))
            # Resolve the original ticket before allowing a later packet on this link.
            if edge in outstanding:
                ticket = outstanding[edge]
                # Pending delivery can neither advance a phase nor authorize a second send.
                if lib.rx_local_pending(owner, peer):
                    require(not lib.rx_local_accepted(owner, peer, ticket), "premature receipt")
                    require(not send(lib, nodes[i], nodes[j], 241, packets[i, 2]), "phase overwrite")
                    continue
                del outstanding[edge]
                prior[edge] = ticket
                # Both deliberately lost receipts must require retransmission.
                if lib.rx_local_accepted(owner, peer, ticket):
                    key = i, j, phases.pop(0)
                    require(key in admitted, "uncommitted success")
                    # Only the second transmission of each interrupted vote can succeed.
                    if key in ((0, 5, 1), (3, 5, 1)):
                        require(attempts[key] == 2, "lost ACK counted")
            # Wait for a new authenticated generation before retrying an absent peer.
            if not phases or not lib.rx_local_generation(owner, peer):
                continue
            key = i, j, phases[0]
            attempts[key] = attempts.get(key, 0) + 1
            require(attempts[key] <= 2, "unbounded retry")
            require(send(lib, nodes[i], nodes[j], 241, packets[i, phases[0]]), "queue admission")
            ticket = lib.rx_local_ticket(owner, peer)
            require(ticket and ticket != prior.get(edge), "ticket reuse")
            require(not lib.rx_local_accepted(owner, peer, prior.get(edge, 0)), "stale receipt")
            outstanding[edge] = ticket
    require(deferred and dropped and late and len(admitted) == 12, "incomplete fanout")


# Attempt a real handshake to a pinned peer offering only the other profile.
def refuse(left, right, key):
    right.ready(RESERVE)
    dial = left.ready(DIAL, right.port, 0, key)
    require(wait(left, right, lambda: left.call(LINK, dial)).status == CLOSED, "cross-profile dial")


# Start a fresh standard mesh with arrivals deliberately preceding accepts.
def retry(image, mgr, standard, records):
    with ExitStack() as stack:
        eps = []
        # Bind every socket first, leaving admission initially unreserved.
        for own in records:
            ep = Endpoint(image, own, [r for r in records if r != own], PROTOCOLS[:1])
            eps.append(ep)
            stack.callback(ep.shutdown)
        ports = {r[0]: ep.port for r, ep in zip(records, eps)}
        clients = [Node(mgr, ep, k, ports, standard.rx_session_size()) for k, ep in zip(ports, eps)]
        # Queue outgoing handshakes before later peers have any accept reservations.
        for node in clients:
            require(node.roster([list(ports)]*3, 100) and standard.rx_snapshot(node.owner), "late roster")
            require(not poll(standard, node, 100, 50), "early greeting")
        started = time.monotonic()
        seen = set()
        backing_off = False
        # Real elapsed time lets dial retries and transport timers advance together.
        while len(seen) < 18:
            elapsed = int((time.monotonic()-started)*1000)
            require(elapsed < 15000, f"startup retry {len(seen)}")
            # Exercise the entire caller round on each process.
            for node in clients:
                event = poll(standard, node, 100+elapsed, 50)
                backing_off |= mgr.rx_backoff(node.owner)
                # Record every directed edge without assuming dial order.
                if event:
                    require(event[2] and standard.rx_ack(node.owner, event[1], ACCEPT), "retried greeting")
                    seen.add((node.key, event[0]))
        require(backing_off and elapsed >= 250, "retry not exercised")


# Use separate stable owners even when both listeners share a validator key.
def run(path, adapter, records, stack, level):
    image = library(path, adapter, level)
    # Isolate all independently linked verification bridges.
    for name in ("manager", "standard", "local"):
        (path/name).mkdir()
    mgr = driver(path/"manager", adapter, level)
    mgr.rx_backoff.argtypes = [c.c_void_p]
    mgr.rx_backoff.restype = c.c_bool
    standard = bridge(path/"standard", adapter, level)
    lib = build(path/"local", adapter, level)
    local, normal = [], []
    # Bind twelve distinct IPv6 loopback listeners before pinning addresses.
    for own in records:
        peers = [r for r in records if r != own]
        local.append(Local(image, lib, own, peers))
        stack.callback(local[-1].shutdown)
        normal.append(Endpoint(image, own, peers, PROTOCOLS[:1]))
        stack.callback(normal[-1].shutdown)
    require(len({ep.port for ep in local+normal}) == 12, "listener separation")
    keys = [r[0] for r in records]
    sets = [keys]*3
    ports = dict(zip(keys, [ep.port for ep in local]))
    regular = dict(zip(keys, [ep.port for ep in normal]))
    nodes = [Node(mgr, ep, k, ports, owner=ep.session) for k, ep in zip(keys, local)]
    grid = [Node(mgr, ep, k, regular, standard.rx_session_size()) for k, ep in zip(keys, normal)]
    # Only standard streams carry a greeting snapshot.
    for node in grid:
        require(standard.rx_snapshot(node.owner), "snapshot")
    # Both managers start from the same public roster with distinct overlays.
    for node in nodes+grid:
        require(node.roster(sets, 100), "roster")
        # No client may pump an initial packet before all accepts are posted.
        node.step(100, 5, False)
        require(mgr.rx_pending(node.owner, False) == 5 and not mgr.rx_pending(node.owner, True), "accept first")
    settle(nodes, sets, 200)
    traffic(lib, standard, nodes, grid)
    delivery(lib, nodes)
    # Use isolated endpoints for real TLS rejection without disturbing the live pins.
    with ExitStack() as probes:
        left = Endpoint(image, records[0], records[1:2], PROTOCOLS[:1])
        probes.callback(left.shutdown)
        right = Local(image, lib, records[1], records[:1])
        probes.callback(right.shutdown)
        refuse(left, right, keys[1])
        refuse(right, left, keys[0])
    retry(image, mgr, standard, records)


# Exercise independent fresh listeners at both native optimization levels.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    args = parser.parse_args()
    records = fixtures(args.identities, range(6))
    # Never carry a socket or queue across runs.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT/"build") as directory, ExitStack() as stack:
            run(Path(directory), args.adapter, records, stack, level)
            print(level, "local evidence passed", flush=True)


# Imports must not bind sockets.
if __name__ == "__main__":
    main()
