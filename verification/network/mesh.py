# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Six public Tiny peers with independent state, custody and audit views."""

import argparse
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory

from adapter import ROOT, library, fixtures, require
from application import application
from pair import Peer, Pair, driver
import reportbranch as branch
from reportbranch import durable, digest
import sync


def folder(path, name):
    """Keep each linked bridge and database in a distinct directory."""
    target = path / str(name)
    target.mkdir()
    return target


class Mesh(ExitStack):
    """Own the public listeners for one scheduled run at one build level."""

    def __init__(self, path, level, options, archives=None):
        """Share executable code only. Bind sockets inside the context."""
        super().__init__()
        self.path, self.level = path, level
        self.keys = fixtures(options.identities, range(6))
        self.head, self.state = branch.genesis(6)
        self.image = library(folder(path, "abi"), options.adapter, level)
        self.net = driver(folder(path, "net"), options.adapter, level)
        self.db = durable.library(folder(path, "db"), level)
        self.producer = branch.producer(folder(path, "producer"), level)
        self.core = branch.native(folder(path, "engine"), options.vectors, level)
        bridge = sync.build(folder(path, "sync"), level)
        self.history = [sync.History(bridge) for _ in self.keys]
        self.engines = [self.engine() for _ in self.keys]
        paths = [folder(path, i) for i in range(6)]
        self.files = [(archives or path) / str(i) / "node.sqlite" for i in range(6)]
        self.apps = [application(paths[i], level, 6, i, self.files[i]) for i in range(6)]
        self.maps = []
        self.nodes = []
        self.local = []

    def engine(self):
        """Create an independent holder for verified state and ancestry."""
        return durable.replay.Engine(self.core.lib, self.core.trie)

    def bind(self, i, local=False):
        """Bind one loopback port using only the other five public pins."""
        peers = self.keys[:i] + self.keys[i+1:]
        node = Peer(self.image, self.net, self.keys[i], peers, digest(self.head), local)
        self.callback(lambda: node.shutdown() if node.owner.value else None)
        return node

    def start(self):
        """Initialize all nodes from the same configured genesis."""
        # Each node must independently commit to and reopen all service records.
        for i, engine in enumerate(self.engines):
            require(engine.start(self.head, self.state) == self.head[32:64], "genesis")
            durable.restore(self.db, engine, self.head, self.files[i])
            self.apps[i].imported(engine, self.head)
            self.history[i].add(engine, self.head)
            self.nodes.append(self.bind(i))
            self.local.append(self.bind(i, True))
        self.maps.append(self.state.copy())

    def deliver(self, sender, receiver, kind, bodies, handler):
        """Deliver to the local inbox or over the negotiated profile."""
        # Local delivery has no self-connection or invented remote identity.
        if sender == receiver:
            return handler(kind, self.keys[sender][0], bodies)
        listeners = self.local if kind >= 240 else self.nodes
        # The channel supplies the actual authenticated identity to the handler.
        with closing(Pair(self.net, listeners[sender], listeners[receiver])) as link:
            return link.call(kind, bodies, handler)

    def call(self, sender, receiver, kind, request=None):
        """Keep request construction and reply verification at the requesting peer."""
        app = self.apps[sender]
        peer = self.keys[receiver][0]
        bodies = app.request(kind, peer) if request is None else request
        reply = self.deliver(sender, receiver, kind, bodies, self.apps[receiver].handle)
        require(reply is not None and app.receive(kind, peer, bodies, reply), (kind, sender, receiver))

    def accept(self, index, wire, ceiling, author=False):
        """Check signatures, run the STF, reopen storage and compare every record."""
        engine = self.engines[index]
        engine.step(wire, ceiling)
        durable.restore(self.db, engine, wire, self.files[index])
        height = len(self.history[index].rows)
        # Compare the author's map with an independent commitment before recording it.
        if author:
            require(height == len(self.maps), "author height")
            require(branch.commitment(list(engine.state.items())) == engine.root, "author root")
            self.maps.append(engine.state.copy())
        # A receiver uses the expected map solely as a post-import assertion.
        else:
            require(engine.state == self.maps[height], "remote map")
            require(engine.root == self.history[ceiling].rows[height][2], "remote root")
        self.apps[index].imported(engine, wire)
        self.history[index].add(engine, wire)

    def reject_bad_seal(self):
        """Prove that a well-framed response from a pinned peer still needs signed import."""
        client, server = self.history[:2]
        engine = self.engines[0]
        before = engine.state.copy(), engine.root, tuple(engine.headers)

        def altered(kind, peer, messages):
            """Corrupt one seal byte after constructing the correct single-block reply."""
            body, = server.serve(kind, peer, messages)
            wire = bytearray(body)
            wire[len(server.rows[1][1]) - 1] ^= 1
            return (bytes(wire),)

        request = client.apply(sync.QUERY)
        reply, = self.deliver(0, 1, 128, (request,), altered)
        wire, = client.page(request, reply)
        # Native verification must reject the signed block before any mutation.
        try:
            engine.step(wire, 1)
        # An unrelated framing or link failure cannot satisfy this test.
        except ValueError as exc:
            require(str(exc).startswith("rejected at stage "), exc)
        # Any successful transition would have trusted the corrupt seal.
        else:
            raise ValueError("accepted an altered seal")
        require(before == (engine.state, engine.root, tuple(engine.headers)), "rejected block changed state")

    def publish(self, slot):
        """The scheduled author alone starts with the newly signed wire."""
        rows = self.apps[3].assurances() if slot == 3 else None
        wire = branch.next_block(self.engines[slot], 6, slot, producer=self.producer, assurances=rows)
        self.accept(slot, wire, slot, author=True)
        # Retry the first transfer with an honest response after native rejection.
        if slot == 1:
            self.reject_bad_seal()
        # Node five goes offline for the guarantee and reconnects for availability.
        for i in range(6):
            # Leave this listener down until the following slot.
            if i == 5 and slot == 2:
                self.nodes[i].shutdown()
                continue
            # A fresh endpoint has no live handles from the original connection.
            if i == 5 and slot == 3:
                self.nodes[i] = self.bind(i)
            # Other nodes have to obtain the block over an authenticated connection.
            if i == slot:
                continue
            tip, page = sync.fetch(self.net, self.nodes[i], self.nodes[slot],
                                   self.history[i], self.history[slot])
            require(len(page) == (2 if i == 5 and slot == 3 else 1), "page length")
            # Catch-up applies every missing transition independently.
            for received in page:
                self.accept(i, received, slot)
            require(digest(self.engines[i].headers[0]) == tip, "announced header")
        print(self.level, "slot", slot, len(self.maps[slot]), self.engines[slot].root.hex(), flush=True)

    def check_views(self, issued, complete):
        """Compare every replay field with the signed fanout and each local identity."""
        count = 12 if complete else 6
        require(len(issued) == len(set(issued)) == count, "distinct statements")
        expected = tuple(value for pair in issued for value in pair)
        opening = self.apps[0].observations()[:8]
        # Only the local validator key differs across these deterministic views.
        for i, app in enumerate(self.apps):
            fields = app.observations()
            require(len(fields) == 9 + 2 * count, ("audit count", i))
            require(fields[8] == self.keys[i][0], ("audit identity", i))
            require(fields[:8] == opening and fields[9:] == expected, ("audit transcript", i))
            require(app.audited == complete, ("audit quorum", i))

    def exchange(self):
        """Run the deterministic report, availability and audit schedule."""
        self.start()
        self.publish(1)
        # The two guarantors independently retain the historically anchored package.
        for i in (0, 3):
            self.apps[i].produced(branch.package(self.engines[i]))
        self.publish(2)
        # Obtain each required column from a different authorized guarantor.
        for i in range(5):
            self.call(i, 0 if i == 3 else 3, 137)
        # Reverse arrival order exercises the scheduled author's sorted inbox.
        for i in reversed(range(5)):
            self.call(i, 3, 141)
        self.publish(3)
        # Reconstruct the package from independently proven historical custody.
        for i in range(3):
            self.call(5, i, 138)
        require(self.apps[5].recovered == self.apps[0].bundle, "recovery")
        # Compare every direct recovery with the independently reconstructed bytes.
        for i in range(5):
            self.call(i, 0 if i == 3 else 3, 147)
            require(self.apps[i].direct == self.apps[5].recovered, "direct package")
        issued = []
        # Announcements and judgments use disjoint listeners and identical peer pins.
        for kind in (240, 145):
            # A signer produces one statement for all six recipients.
            for i, app in enumerate(self.apps):
                request = app.request(kind, self.keys[(i+1) % 6][0])
                issued.append((bytes([kind]), request[0]))
                # Include local admission without contacting the network.
                for j in range(6):
                    self.call(i, j, kind, request)
            self.check_views(issued, kind == 145)
        print(self.level, "six matching maps and verified audit views", flush=True)


def arguments():
    """Use the same pinned fixture data with any compatible transport."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    parser.add_argument("--vectors", type=Path, default=ROOT / "build/conformance")
    return parser.parse_args()


def run(options, after=None):
    """Keep every resource alive until the optional continuation returns."""
    # Separate directories prevent dynamic loader reuse between build levels.
    for level in ("-O0", "-O3"):
        # SQLite files and binaries remain local to the isolated build directory.
        with TemporaryDirectory(dir=ROOT / "build") as directory, Mesh(Path(directory), level, options) as mesh:
            mesh.exchange()
            # A later phase may consume only this level's live, audited histories.
            if after is not None:
                after(mesh)


# The module can also supply the active mesh to consensus verification.
if __name__ == "__main__":
    run(arguments())
