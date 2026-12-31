# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run the public Tiny loopback schedule through BEEFY and restart."""

import ctypes as c
import multiprocessing
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from adapter import ROOT, U, View, view, require, build_library
from consensus import finalize, library, open_group, restart
from evidenceflow import EvidenceFlow
from mesh import Mesh, arguments, folder
from reportbranch import HERE, digest, durable


class RestoredFlow(EvidenceFlow):
    """Forbid new reservations and completions when checking durable releases."""

    def _provider(self, op, after, token=0, reply=b""):
        """Only inspection and readback are permitted after restart."""
        require(op in (0, 3), "missing durable share")
        return super()._provider(op, after, token, reply)


def activate(group, targets, factory=EvidenceFlow):
    """Derive each finalized segment independently from the local journal."""
    flows = [factory(node) for node in group]
    # Every journal must expose the same ordered segment exactly once.
    for flow in flows:
        require(flow.activate() == targets, "finalized order")
        require(flow.activate() == (), "duplicate activation")
    return flows


def distribute(mesh, flows, target):
    """Collect six individual statements and distribute the checked group."""
    def send(i, j, kind, packet):
        """Check both admission at the destination and completion at the source."""
        response = mesh.deliver(i, j, kind, packet, flows[j].handle)
        require(response == () and flows[i].receive(kind, mesh.keys[j][0], packet, response),
                (kind, i, j))

    shares = tuple(flow.request(244, mesh.keys[0][0], target=target) for flow in flows)
    # A peer can deliver a corrupted signature even on an authenticated link.
    raw, = shares[1]
    bad = raw[:-1] + bytes([raw[-1] ^ 1])
    require(mesh.deliver(1, 0, 244, (bad,), flows[0].handle) is None, "corrupt share")
    require(not flows[0].shares[target], "invalid coverage")
    # Include the collecting node through local delivery.
    for i, packet in enumerate(shares):
        send(i, 0, 244, packet)
    require(flows[0].shares[target] == {i: p[0] for i, p in enumerate(shares)}, "positions")
    proof = flows[0].request(245, mesh.keys[1][0], target=target)
    # Every peer must verify the exact same aggregate and position list.
    for j, flow in enumerate(flows):
        send(0, j, 245, proof)
        require(flow.groups[target] == {tuple(range(6)): proof[0]}, "aggregate")
    return shares


def linked(mesh):
    """Use one linked provider and six independent coordinator instances."""
    suffix = "dylib" if sys.platform == "darwin" else "so"
    provider = ROOT / "build" / "bls" / "release" / f"librx_bls.{suffix}"
    return library(folder(mesh.path, "consensus"), mesh.level, HERE / "beefybranch.xlls", (provider,))


def exercise(mesh):
    """Verify all targets on live peers, then repeat after fork recovery."""
    lib = linked(mesh)
    group = finalize(mesh, lib)
    targets = tuple(digest(row[1]) for row in mesh.history[0].rows[1:])
    flows = activate(group, targets)
    # Request every target after activation has already reached the tip.
    saved = [distribute(mesh, flows, target) for target in targets]
    print(mesh.level, "verified 18 individual shares and three six-position aggregates", flush=True)
    reopened = restart(mesh, lib, group)
    restored = activate(reopened, targets, RestoredFlow)
    (mesh.path / "expected-package").write_bytes(mesh.apps[5].recovered)
    # Save the original release bytes for an independent comparison after restart.
    for slot, (target, expected) in enumerate(zip(targets, saved), 1):
        actual = tuple(flow.request(244, mesh.keys[0][0], target=target) for flow in restored)
        require(actual == expected, "durable release")
        # Each peer retains only its own previous packet for the comparison.
        for i, packet in enumerate(expected):
            (mesh.files[i].parent / f"share-{slot}").write_bytes(packet[0])
    print(mesh.level, "replayed three finalized targets and all 18 durable releases", flush=True)


def reader(path, level):
    """Read wires and complete posteriors through the native archive API."""
    names = ("storage", "chain", "types", "codecs")
    roots = [arg for m in names for arg in ("-I", f"rx-{m}={m}")]
    roots += ["-I", "vendor/xllc-bindings/bindings/libc"]
    image = build_library(path, HERE / "recover.xlls", roots, level=level,
                          libraries=(ROOT / "build/storage/sqlite3.o",))
    image.rx_recover_chain.argtypes = [c.c_void_p] * 4 + [U] * 3
    image.rx_recover_chain.restype = c.c_bool
    return image


def read(lib, path):
    """Copy all five records while their raw backing is live."""
    raw, rows, wires = c.create_string_buffer(5 * 65536), (durable.Output * 95)(), (View * 5)()
    file = view(bytes(path.resolve()) + bytes(1))
    require(lib.rx_recover_chain(c.byref(file), raw, rows, wires, len(raw), len(rows), len(wires)),
            "incomplete archive")
    # Keep binary values intact even when empty or containing zeroes.
    for i, wire in enumerate(wires):
        state = {bytes(r.key): c.string_at(r.data, r.length) for r in rows[i * 19:(i + 1) * 19]}
        require(len(state) == 19, "duplicate key")
        yield c.string_at(wire.data, wire.size), state


def save(mesh):
    """Persist only received audit bodies alongside each node's own database."""
    # The opening must be derived afresh from signed execution.
    for file, app in zip(mesh.files, mesh.apps):
        fields = app.observations()
        require(len(fields) == 33, "incomplete transcript")
        # These numbered fixture files are local test inputs.
        for j, body in enumerate(fields[10::2]):
            (file.parent / f"statement-{j}").write_bytes(body)


def recover(mesh):
    """Reexecute the signed histories before reopening any finality writer."""
    lib = reader(folder(mesh.path, "reader"), mesh.level)
    maps = []
    issued = []
    # Each engine is initially empty and each peer reads only its own archive.
    for i, file in enumerate(mesh.files):
        engine, app = mesh.engines[i], mesh.apps[i]
        # Genesis, three successive imports and the separate sibling are mandatory.
        for slot, (wire, state) in enumerate(read(lib, file)):
            # Local configuration is the sole genesis authority.
            if slot == 0:
                require(wire == mesh.head, "genesis identity")
                engine.start(mesh.head, mesh.state)
            # Execute the fork independently without replacing the canonical engine.
            elif slot == 4:
                engine = mesh.engine()
                engine.start(mesh.head, mesh.state)
                engine.step(wire, slot)
            # Reconstruct the canonical report and audit opening.
            else:
                engine.step(wire, slot)
            require(engine.state == state and engine.root == engine.commitment(state), "stored map")
            mesh.history[i].add(engine, wire)
            # The later sibling does not carry the selected audit assignment.
            if slot < 4:
                app.imported(engine, wire)
            # Compare the five fully executed posteriors across nodes.
            if i == 0:
                maps.append((state, engine.root))
            # Never use the first node's results to compute another node's state.
            else:
                require(maps[slot] == (state, engine.root), "peer map")
        # Revalidate individual statements without requesting any fresh signatures.
        for j in range(12):
            kind = 240 if j < 6 else 145
            body = (file.parent / f"statement-{j}").read_bytes()
            require(app.audit.accept(kind, body), "statement")
            # Use the first verified set solely as an equality check.
            if i == 0:
                issued.append((bytes([kind]), body))
        mesh.nodes.append(mesh.bind(i))
        mesh.local.append(mesh.bind(i, True))
    mesh.check_views(issued, True)
    print(mesh.level, "replayed 30 complete maps and six audit transcripts", flush=True)


def resume(path, level, options):
    """Run in a new interpreter without live signers, transport handles or views."""
    with Mesh(folder(path, "cold"), level, options, archives=path) as mesh:
        recover(mesh)
        lib = linked(mesh)
        group = open_group(mesh, lib, False)
        # Recheck exact best and finalized identities and round on each peer.
        for node in group:
            node.verify()
        targets = tuple(digest(row[1]) for row in mesh.history[0].rows[1:4])
        flows = activate(group, targets, RestoredFlow)
        # Rebind both profiles and prove that historical custody still serves.
        for i in range(3):
            mesh.call(5, i, 138)
        require(mesh.apps[5].recovered == (path / "expected-package").read_bytes(), "cold recovery")
        # Repeat distribution after all old connections and writers have closed.
        for slot, target in enumerate(targets, 1):
            shares = distribute(mesh, flows, target)
            # Compare every released byte with its pre-restart counterpart.
            for i, packet in enumerate(shares):
                require(packet[0] == (mesh.files[i].parent / f"share-{slot}").read_bytes(), "cold release")
        print(level, "fresh process verified six anchors, custody and 18 identical releases", flush=True)


def main():
    """Pass only directory paths, public configuration and compiler level to the child."""
    options = arguments()
    # Use distinct directories for the two optimization levels.
    for level in ("-O0", "-O3"):
        # Keep the six archives until the cold verification process exits.
        with TemporaryDirectory(dir=ROOT / "build") as directory:
            path = Path(directory)
            # Release every writer and listener before starting the child.
            with Mesh(path, level, options) as mesh:
                mesh.exchange()
                exercise(mesh)
                save(mesh)
            child = multiprocessing.get_context("spawn").Process(target=resume, args=(path, level, options))
            child.start()
            child.join()
            require(child.exitcode == 0, "fresh process")
            child.close()


# Standalone execution keeps spawned interpreters out of the parent schedule.
if __name__ == "__main__":
    main()
