# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Signed late join, interrupted reverse retrieval and two-phase local proof delivery."""

import ctypes as c
from pathlib import Path
from tempfile import TemporaryDirectory
import time

import evidence
from adapter import Endpoint, ROOT, U, View, build_library, require, view
from manager import Node, driver, settle
from mesh import Mesh, arguments, folder
from reportbranch import digest, durable, views
from up import ACCEPT, REJECT, bridge, poll
import consensus
import sync

SNAPSHOT, REPLY, BEGIN, FETCH, PAGE, BLOCK, COMMITTED = range(7)


# Pin every new listener before the first pump on either profile.
def listeners(mesh, mgr, standard, local):
    genesis = digest(mesh.head)
    protocol = b"jamnp-s/1/" + genesis.hex()[:8].encode()
    udp, side = [], []
    # Even the recovering validator uses real, independent pinned sockets.
    for own in mesh.keys:
        peers = [r for r in mesh.keys if r != own]
        udp.append(Endpoint(mesh.image, own, peers, (protocol,)))
        mesh.callback(udp[-1].shutdown)
        side.append(evidence.Local(mesh.image, local, own, peers, genesis))
        mesh.callback(side[-1].shutdown)
    keys = [r[0] for r in mesh.keys]
    ports = dict(zip(keys, [ep.port for ep in udp]))
    separate = dict(zip(keys, [ep.port for ep in side]))
    grid = [Node(mgr, ep, k, ports, standard.rx_session_size()) for k, ep in zip(keys, udp)]
    relay = [Node(mgr, ep, k, separate, owner=ep.session) for k, ep in zip(keys, side)]
    sets = [keys]*3
    # Reserve accept capacity before a caller can pump an early dial.
    for node in grid+relay:
        require(node.roster(sets, 100), "roster")
        node.step(100, 5, False)
    settle(grid, sets, 200)
    settle(relay, sets, 200)
    return grid, relay


# Recover only from the actual received greeting and wire bytes.
def recover(mesh, nodes, standard, walk):
    receiver, server = nodes[5], nodes[1]
    archive = mesh.history[1]
    fresh = sync.History(archive.lib)
    engine = mesh.engine()
    engine.start(mesh.head, mesh.state)
    fresh.add(engine, mesh.head)
    storage = U*((walk.rx_walk_size()+7)//8)
    cursor = storage()

    # Each call borrows a new snapshot of this participant's accepted rows.
    def apply(node, mode, body=b"", token=0):
        history = fresh if node is receiver else archive
        fields = views(*(v for row in history.rows for v in row))
        anchor = 0 if node is receiver else len(history.rows)-1
        out = View()
        ok = walk.rx_walk(node.owner, cursor, fields, len(history.rows), anchor, mode, token,
                          c.byref(view(body)), c.byref(out))
        # A partial walk cannot supply a block even after some valid pages.
        if mode == BLOCK:
            return c.string_at(out.data, out.size) if ok else None
        require(ok, ("walk", mode))

    # Model the sender's finalized checkpoint without any later leaf or notice.
    for node in nodes:
        apply(node, SNAPSHOT)
    peer = c.byref(view(server.key))
    started = time.monotonic()
    pages, interrupted, pending, target = 0, False, False, None
    # Keep every listener live through a real disconnect and reauthentication.
    while pages < 3:
        now = 200 + int((time.monotonic()-started)*1000)
        require(now < 20200, ("recovery deadline", pages, interrupted))
        # Give all other links progress even during ancestry recovery.
        for node in nodes:
            event = poll(standard, node, now, 50, True)
            # Ignore incomplete streams without treating silence as a reply.
            if not event:
                continue
            key, token, kind, response, request, body = event
            # Reconnection must advertise a usable anchor even with no leaves.
            if kind == 0:
                require(len(body) == 37 and body[-1] == 0, "anchor only")
                require(standard.rx_ack(node.owner, token, ACCEPT), "hello")
                # Use one selected grid neighbour for the entire walk.
                if node is receiver and key == server.key:
                    target = fresh.hint(body, True)
                    apply(node, BEGIN, target)
                continue
            require(kind == 128, "unexpected stream")
            # A request is always answered from the selected local archive.
            if not response:
                require(node is server and key == receiver.key, "wrong request")
                apply(server, REPLY, token=token)
                continue
            require(node is receiver and key == server.key and pending, "wrong response")
            require(len(fresh.page(request, body)) == 1, "single page")
            apply(receiver, PAGE, body)
            require(standard.rx_ack(node.owner, token, ACCEPT), "page acceptance")
            pages += 1
            pending = False
            # Lose the first page before any ancestor can reach signed import.
            if not interrupted:
                require(apply(receiver, BLOCK) is None and len(fresh.rows) == 1, "partial import")
                old = receiver.links[server.key][0]
                require(receiver.lib.rx_drop(receiver.owner, c.byref(receiver.ep.owner), peer, old), "disconnect")
                require(not standard.rx_ack(receiver.owner, token, ACCEPT), "stale token")
                cursor = storage()
                interrupted, target, pages = True, None, 0
        # The next reverse request may only start after its predecessor retires.
        if target and pages < 3 and not pending and not standard.rx_pending_page(receiver.owner, peer):
            apply(receiver, FETCH, server.key)
            pending = True
    require(interrupted and target == digest(archive.rows[3][1]), "missed finalized tip")
    database = mesh.path/"late.sqlite"
    durable.restore(mesh.db, engine, mesh.head, database)
    # Verify each seal, execute the STF and reopen the database before advancing.
    for height in range(1, 4):
        wire = apply(receiver, BLOCK)
        engine.step(wire, height)
        durable.restore(mesh.db, engine, wire, database)
        fresh.add(engine, wire)
        require(fresh.rows[-1] == archive.rows[height], "signed history mismatch")
        apply(receiver, COMMITTED)
    require(apply(receiver, BLOCK) is None and engine.state == mesh.maps[3], "late posterior")
    print(mesh.level, "interrupted reverse walk recovered three signed ancestors", flush=True)


class RestartMesh(Mesh):
    """Reuse the audited signed fixture, routing CE 243 through the live scheduler."""

    # Build the verification bridges once per optimization level.
    def prepare(self, adapter):
        mgr = driver(folder(self.path, "manager"), adapter, self.level)
        standard = bridge(folder(self.path, "standard"), adapter, self.level)
        self.local_api = evidence.build(folder(self.path, "evidence"), adapter, self.level)
        self.manager = mgr
        self.standard = standard
        walk = build_library(folder(self.path, "walk"), Path(__file__).with_suffix(".xlls"),
                             ["-I", "fixture=verification/network"], level=self.level,
                             libraries=(adapter.resolve(),))
        ptr = c.c_void_p
        walk.rx_walk_size.restype = U
        walk.rx_walk.argtypes = [ptr, ptr, ptr, U, U, c.c_uint8, U, ptr, ptr]
        walk.rx_walk.restype = c.c_bool
        self.walk = walk
        self.former = 0

    # A recovering peer misses both ordinary voting rounds in the base fixture.
    def deliver(self, sender, receiver, kind, bodies, handler):
        # Keep the existing votes, commitments and audit verification unchanged.
        if kind != 243:
            return super().deliver(sender, receiver, kind, bodies, handler)
        require((sender, receiver) == (0, 5), "unexpected relay")
        lib = self.local_api
        # Bring the new endpoints online only after five voters finalize.
        # Earlier builds and voting can exceed the transport idle timeout.
        if not self.former:
            grid, self.relay = listeners(self, self.manager, self.standard, lib)
            self.joined = time.monotonic()
            recover(self, grid, self.standard, self.walk)
        left, right = self.relay[sender], self.relay[receiver]
        key = c.byref(view(right.key))
        started = time.monotonic()
        result, delivered, queued = None, False, False
        # The second proof must arrive on a fresh authenticated generation.
        while True:
            now = 200 + int((time.monotonic()-self.joined)*1000)
            require(time.monotonic()-started < 15, ("proof deadline", self.former, queued, delivered))
            # Consume only packets actually delivered by the local listener.
            for node in self.relay:
                event = evidence.receive(lib, node, now)
                # Pending delivery never enters the consensus handler.
                if not event:
                    continue
                require(node is right and not delivered and event[1:] == (left.key, 243, bodies[0]), "proof identity")
                result = handler(event[2], event[1], (event[3],))
                decision = ACCEPT if result == () else REJECT
                require(lib.rx_local_ack(node.owner, event[0], decision), "proof decision")
                delivered = True
            generation = lib.rx_local_generation(left.owner, key)
            # Backpressure and lost generations are never delivery success.
            if not queued and generation and generation != self.former:
                require(evidence.send(lib, left, right, 243, bodies[0]), "proof queue")
                queued = generation
            # A vanished generation cannot count as a successful send.
            if queued and not delivered and not lib.rx_local_pending(left.owner, key):
                require(generation != queued, "unanswered live proof")
                queued = False
            # Force link replacement after the deliberately damaged proof.
            if delivered and not lib.rx_local_pending(left.owner, key):
                # The valid retry must traverse the replacement connection.
                if not self.former:
                    require(result is None and generation, "damaged proof")
                    require(left.lib.rx_drop(left.owner, c.byref(left.ep.owner), key, generation), "local drop")
                    self.former = generation
                return result


# Keep the signed, SQLite-backed exercise outside routine unit checks.
def main():
    options = arguments()
    # Each independent test level starts from empty databases.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT/"build") as directory, RestartMesh(Path(directory), level, options) as mesh:
            mesh.exchange()
            mesh.prepare(options.adapter)
            consensus.exercise(mesh)


# Never start a listener merely by importing the helper.
if __name__ == "__main__":
    main()
