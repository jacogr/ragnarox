# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Local Tiny finality on six separately imported and audited histories."""

import ctypes as c
from pathlib import Path
import struct
import sync

from adapter import View, view, require, U
from mesh import arguments, folder, run
from reportbranch import ROOT, HERE, CONTEXT, bander, durable, ed25519, digest, proof, verify, views

ADVANCE, COMMIT, CATCH_UP, ADMIT_CATCH_UP = 1, 2, 3, 5
TARGET = 3


def library(out, level, source=HERE / "consensus.xlls", libraries=()):
    """Link the live coordinator with optional downstream evidence consumers."""
    names = ("beefy", "finality", "storage", "chain", "types", "codecs", "audit", "stf", "work",
             "assurance", "guarantee", "erasure", "merkle", "pvm", "lib/crypto", "network")
    roots = [arg for m in names for arg in ("-I", f"rx-{Path(m).name}={m}")]
    roots += ["-I", "vendor/xllc-bindings/bindings/libc", "-I", f"fixture={HERE}",
              "-I", "rx-live=verification/finality"]
    image = verify.build_library(out, source, roots, level=level,
                                 libraries=(ROOT / "build/storage/sqlite3.o", bander.build(), *libraries))
    ptr, flag, byte, data, integer = c.c_void_p, c.c_bool, c.c_uint8, c.c_char_p, c.c_int64
    image.rx_consensus_size.restype = U
    image.rx_consensus.argtypes = [ptr, ptr, ptr, U, ptr, U, flag]
    image.rx_consensus.restype = flag
    image.rx_consensus_heads.argtypes = [ptr]
    image.rx_consensus_heads.restype = flag
    # The live coordinator is the first field of the aligned fixture storage.
    for name, result, args in (
            ("build", flag, [ptr]), ("apply", integer, [byte, U, data, U]),
            ("status", flag, [U, U, U]), ("close", flag, []), ("vote", flag, [data, U]),
            ("begin", integer, [U, byte, U, ptr]), ("record", flag, [U, U, data, U]),
            ("release", integer, [U, ptr])):
        fn = getattr(image, "rx_live_" + name)
        fn.argtypes = [ptr, *args]
        fn.restype = result
    return image


class Consensus:
    """One local signer and journal, borrowing only its own verified evidence."""

    def __init__(self, lib, index, path, history, app, start=True):
        """Keep all borrowed bytes alive until the SQLite connection closes."""
        self.obj = (U * ((lib.rx_consensus_size() + 7) // 8))()
        self.index, self.lib = index, lib
        self.genesis = digest(history.rows[0][1])
        self.fields = views(*(v for row in history.rows for v in (digest(row[1]), row[2], row[0])))
        self.audit = views(*app.observations())
        self.tip = history.rows[TARGET][1:3]
        file = view(bytes(path.resolve()) + bytes(1))
        require(lib.rx_consensus(self.obj, c.byref(file), self.fields, len(history.rows),
                                 self.audit, len(self.audit), start), "consensus")

    def vote(self, phase, number):
        """Reserve, sign externally and release only the exact authorized bytes."""
        result = View()
        token = self.lib.rx_live_begin(self.obj, self.index, phase, TARGET, c.byref(result))
        require(token > 0, ("begin", token))
        raw = c.string_at(result.data, result.size)
        prefix = b"RXGV1" + self.genesis + struct.pack("<QQBH", 0, number, phase, self.index)
        require(raw == prefix + b"".join(self.tip), "vote")
        sig = ed25519(1, raw, first=self.index)[1]
        require(self.lib.rx_live_record(self.obj, token, 11, sig, len(sig)), "record")
        require(self.lib.rx_live_release(self.obj, TARGET, c.byref(result)) == 1, "release")
        wire = c.string_at(result.data, result.size)
        require(wire == raw + sig, "signed")
        return wire

    def apply(self, mode, wire=b""):
        """Distinguish a protocol rejection from an unexpected storage failure."""
        result = self.lib.rx_live_apply(self.obj, mode, self.index, wire, len(wire))
        require(result >= 0, "storage")
        return result == 1

    def handle(self, kind, peer, bodies):
        """The authenticated relay may differ from the original voter."""
        # Each local finality stream carries one body from a pinned validator.
        if len(peer) != 32 or len(bodies) != 1:
            return None
        wire, = bodies
        # The coordinator authenticates every signed vote before retention.
        if kind == 241:
            return () if self.lib.rx_live_vote(self.obj, wire, len(wire)) else None
        # Justifications advance the anchor in the active round.
        if kind == 242:
            return () if self.apply(COMMIT, wire) else None
        # Jump only after admitting both phases of the future round.
        if kind == 243 and self.apply(ADMIT_CATCH_UP, wire):
            return () if self.apply(CATCH_UP, wire) else None
        return None

    def build(self):
        """Export the native justification for independent peer verification."""
        out = View()
        require(self.lib.rx_live_build(self.obj, c.byref(out)), "build")
        return c.string_at(out.data, out.size)

    def verify(self):
        """Check the durable round, best and finalized targets and proof replay."""
        require(self.lib.rx_live_status(self.obj, TARGET, 0, 3), "round three")
        require(self.lib.rx_consensus_heads(self.obj), "durable heads")

    def close(self):
        """Drop the database handle before reconstruction."""
        # ExitStack can revisit a coordinator closed during restart.
        if self.obj is not None:
            require(self.lib.rx_live_close(self.obj), "close")
            self.obj = None


def catch_up(candidate, phases):
    """Independently encode the local two-phase proof from released votes."""
    # The common prefix carries genesis, set, round and target.
    packet = b"RXGC1" + candidate[5:181]
    # Preserve phase order and the exact number of released votes.
    for votes in phases:
        packet += len(votes).to_bytes(2, "little")
        # Replace each full signed header with its digest, retaining root and signature.
        for i, vote in enumerate(votes):
            packet += i.to_bytes(2, "little") + digest(vote[56:-96]) + vote[-96:]
    require(packet[181 + 2 + 130 * len(phases[0]):] == candidate[181:], "canonical commits")
    return packet


def open_group(mesh, lib, start):
    """Register each successful open immediately for cleanup on partial failure."""
    group = []
    # Each archive uses its own accepted history and observations.
    for i, history in enumerate(mesh.history):
        node = Consensus(lib, i, mesh.files[i], history, mesh.apps[i], start)
        mesh.callback(node.close)
        group.append(node)
    return group


def finalize(mesh, lib):
    """Five voters finalize and one lagging peer catches up independently."""
    group = open_group(mesh, lib, True)

    def send(i, j, kind, body):
        """Every successful packet must receive a clean reply FIN."""
        require(mesh.deliver(i, j, kind, (body,), group[j].handle) == (), (kind, i, j))

    def ballot(number):
        """Complete the prevote fanout before authorizing any precommit."""
        phases = []
        # A complete prevote set authorizes the following precommit.
        for phase in (1, 2):
            votes = [node.vote(phase, number) for node in group[:5]]
            phases.append(votes)
            # Each node includes its own released vote.
            for i, vote in enumerate(votes):
                # Leave peer five outside the ordinary voting rounds.
                for j in range(5):
                    send(i, j, 241, vote)
        return phases

    ballot(1)
    packet = group[0].build()
    # Independently constructed justifications must agree before adoption.
    for i, node in enumerate(group[:5]):
        require(node.build() == packet, "commit equality")
        send(0, i, 242, packet)
        require(node.apply(ADVANCE), "advance")
    phases = ballot(2)
    packet = catch_up(group[0].build(), phases)
    damaged = packet[:-1] + bytes([packet[-1] ^ 1])
    require(mesh.deliver(0, 5, 243, (damaged,), group[5].handle) is None, "bad signature")
    require(lib.rx_live_status(group[5].obj, 0, 0, 1), "premature catch-up")
    send(0, 5, 243, packet)
    # The five original voters advance normally through the same round.
    for node in group[:5]:
        require(node.apply(ADVANCE), "advance two")
    # The lagging peer must converge on the same durable decision.
    for node in group:
        node.verify()
    print(mesh.level, "six finalized slot-three targets at round three", flush=True)
    return group


def sibling(head):
    """Sign the public slot-four fallback block on genesis with an empty extrinsic."""
    _, output = proof(0, CONTEXT)
    vrf, _ = proof(0, b"jam_entropy" + output)
    xt = digest(digest(bytes(1)) * 4 + digest(bytes(3)))
    unsigned = digest(head) + head[32:64] + xt + struct.pack("<II", 4, 0) + vrf + bytes(1)
    seal, _ = proof(0, CONTEXT, unsigned)
    return unsigned + seal + bytes(7)


def import_fork(mesh):
    """Serve the signed sibling from an isolated genesis branch over CE 128."""
    sender = sync.History(mesh.history[0].lib)
    sender.rows.append(mesh.history[0].rows[0])
    wire = sibling(mesh.head)
    expected = None
    # Each recipient uses a fresh genesis view for the competing branch.
    for i, history in enumerate(mesh.history):
        fork = mesh.engine()
        fork.start(mesh.head, mesh.state)
        # Remote import starts from a separate single-anchor history.
        if i:
            client = sync.History(history.lib)
            client.add(fork, mesh.head)
            tip, page = sync.fetch(mesh.net, mesh.nodes[i], mesh.nodes[0], client, sender)
            received, = page
        # Only the originating peer may use the locally signed bytes.
        else:
            received = wire
        fork.step(received, 4)
        durable.restore(mesh.db, fork, received, mesh.files[i])
        # Only the first peer has local access to the signed sibling.
        if i == 0:
            sender.add(fork, received)
            expected = fork.state.copy(), fork.root
        # Check the advertised tip and all service entries after import.
        else:
            require(digest(fork.headers[0]) == tip, "sibling announcement")
            require((fork.state, fork.root) == expected, "sibling map")
        history.add(fork, received)


def restart(mesh, lib, group):
    """Reopen with a later sibling that cannot displace the finalized path."""
    # Release every live writer before introducing the competing branch.
    for node in group:
        node.close()
    import_fork(mesh)
    reopened = open_group(mesh, lib, False)
    # Recheck the original journal after strict selection over both branches.
    for node in reopened:
        node.verify()
    print(mesh.level, "six matching durable anchors after fork and reopen", flush=True)
    return reopened


def exercise(mesh):
    """Run consensus on the audited report branch at this build level."""
    lib = library(folder(mesh.path, "consensus"), mesh.level)
    restart(mesh, lib, finalize(mesh, lib))


# Downstream fixtures can retain the same coordinators between the two phases.
if __name__ == "__main__":
    run(arguments(), exercise)
