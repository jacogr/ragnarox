# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public loopback genesis and signed fallback branch with one core-one report."""

import argparse
import ctypes as c
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / src) for src in ("chain", "storage")]
import durable
from signed import (View, bander, block, commitment, digest, ed25519, fixture,
                    genesis as empty, key, native, proof, verify, views)

CODE = bytes(12) + bytes.fromhex("06000000000002320001")
CONTEXT = b"jam_fallback_seal" + bytes(32)


def record(prefix):
    """Interleave the four zero service-index bytes with the preimage subkey."""
    part = digest(prefix.to_bytes(4, "little") + digest(CODE))
    return b"".join(bytes([0, i]) for i in part[:4]) + part[4:27]


def roster_keys(n):
    """Batch the public BEEFY example requests used by registry.signer."""
    requests = b"".join(i.to_bytes(2, "little") + b"jam_beefy" + bytes(32) for i in range(n))
    reply = subprocess.check_output([ROOT / "build/bls/release/examples/public"], input=requests)
    # A missing response would shift every subsequent validator identity.
    if len(reply) != 368 * n:
        raise ValueError("unexpected public signer response size")
    return tuple(reply[i:i + 144] for i in range(0, len(reply), 368))


def genesis(n):
    """Commit to all service records and the configured public validator keys."""
    # The fallback schedules and core counts only cover these two profiles.
    if n not in (6, 1023):
        raise ValueError("unknown profile")
    state, _, _ = empty(n, False, fixture(n)["keys"], ed25519(n, b"")[0])
    state[key(255)] = bytes(1) + digest(CODE) + struct.pack(
        "<IIQQQQQQIIII", 0, 0, 10**9, 0, 7, 0, len(CODE) + 81, 0, 2, 0, 0, 0)
    state[record(0xfffffffe)] = CODE
    state[record(len(CODE))] = bytes([1]) + bytes(4)
    state[key(1)] = bytes([0, 1]) + digest(digest(CODE)) + bytes(n // 3 - 2)
    prefix = 1 if n == 6 else 2
    roster = bytearray(state[key(8)])
    # Keep Bandersnatch, Ed25519 and metadata intact in each validator record.
    for i, public in enumerate(roster_keys(n)):
        pos = prefix + i * 336 + 64
        roster[pos:pos + 144] = public
    state[key(4)] = bytes(roster) + state[key(4)][len(roster):]
    # The three epoch views start with the same public identities.
    for chapter in (7, 8, 9):
        state[key(chapter)] = bytes(roster)
    return bytes(32) + commitment(list(state.items())) + bytes(233), state


def producer(directory, level):
    """Link the fixture against the native prior reader and guarantee producer."""
    modules = ("assurance", "audit", "guarantee", "work", "stf", "types", "codecs",
               "lib/crypto", "pvm", "erasure", "merkle")
    roots = [x for m in modules for x in ("-I", f"rx-{Path(m).name}={m}")]
    lib = verify.build_library(directory, HERE / "reportbranch.xlls", roots, level=level,
                               libraries=(bander.build(),))
    fn = lib.rx_produce
    fn.argtypes = [c.c_bool, c.POINTER(View), c.c_void_p]
    fn.restype = c.c_bool
    return fn


def package(engine):
    """Anchor a single no-import work item to the actual slot-one history."""
    parent = digest(engine.headers[0])
    anchor = parent + (1).to_bytes(4, "little") + engine.root
    wire = bytearray(265)
    wire[4:36] = digest(CODE)
    wire[36:104] = anchor
    wire[104:136] = engine.state[key(3)][33:65]
    wire[136:204] = anchor
    wire[207] = 1
    wire[212:244] = digest(CODE)
    wire[244] = 22
    wire[252] = 7
    return bytes(wire)


def candidate(engine, n, fn):
    """Bind the producer to all nineteen records of the imported posterior."""
    chapters = [key(i) for i in range(1, 17)]
    records = sorted(engine.state.keys() - set(chapters))
    # The native fixture has space for exactly these three service entries.
    if set(records) != {key(255), record(len(CODE)), record(0xfffffffe)}:
        raise ValueError("unexpected service map")
    extra = [x for k in records for x in (k, engine.state[k])]
    # Reject a stale root before pairing a service map with its lookup anchor.
    if engine.root != commitment(list(engine.state.items())):
        raise ValueError("uncommitted report parent")
    args = views(*(engine.state[k] for k in chapters), *extra,
                 digest(engine.headers[0]), engine.root, package(engine))
    out = c.create_string_buffer(435)
    # Failure leaves no report to sign.
    if not fn(n == 1023, args, out):
        raise ValueError("native report production failed")
    return out.raw[:431], struct.unpack_from("<HH", out.raw, 431)


def next_block(engine, n, slot, *, producer=None, assurances=None):
    """Seal after the report or supplied ordered assurance extrinsics are available."""
    # This fixture has a fixed three-slot fallback schedule.
    if n not in (6, 1023) or slot not in (1, 2, 3) or (assurances is not None and slot != 3):
        raise ValueError("unexpected report branch slot")
    parent = engine.headers[0]
    # Require the preceding accepted slot, including slot-zero genesis.
    if int.from_bytes(parent[96:100], "little") != slot - 1:
        raise ValueError("unexpected parent slot")
    # The first block establishes an anchor with no extrinsics.
    if slot == 1:
        return block(parent, engine.root, slot, CONTEXT)
    guarantees = available = hashes = bytes(1)
    # The extrinsic commitment substitutes the report digest for its body.
    if slot == 2:
        # A missing native producer cannot be replaced by canned report bytes.
        if producer is None:
            raise ValueError("slot two requires a linked report producer")
        report, pair = candidate(engine, n, producer)
        message = b"jam_guarantee" + digest(report)
        suffix = bytes([2, 0, 0, 0, 2]) + b"".join(
            i.to_bytes(2, "little") + ed25519(1, message, first=i)[1] for i in pair)
        guarantees = b"\1" + report + suffix
        hashes = b"\1" + digest(report) + suffix
    # Admit the exact quorum used by this fixture.
    if slot == 3:
        count = 2 * (n // 3) + 1
        bits = bytes([2]) + bytes(n // 3 // 8)
        # Standalone checks can generate their own public test assurances.
        if assurances is None:
            sigs = ed25519(count, b"jam_available" + digest(digest(parent) + bits))[1]
            assurances = [bits + i.to_bytes(2, "little") + sigs[i * 64:(i + 1) * 64]
                          for i in range(count)]
        # Enforce body shape before passing the signed bytes to STF import.
        if len(assurances) != count or any(len(a) != len(bits) + 66 for a in assurances):
            raise ValueError("incorrect availability quorum")
        available = (b"\5" if n == 6 else b"\x82\xab") + b"".join(assurances)
    xt = digest(digest(bytes(1)) * 2 + digest(hashes) + digest(available) + digest(bytes(3)))
    # Derive the entropy first, then seal only the completed header.
    _, seal = proof(slot, CONTEXT)
    vrf, _ = proof(slot, b"jam_entropy" + seal)
    unsigned = (digest(parent) + engine.root + xt + slot.to_bytes(4, "little")
                + bytes(2) + slot.to_bytes(2, "little") + vrf + bytes(1))
    signature, output = proof(slot, CONTEXT, unsigned)
    # Reject an inconsistent public prover response before publishing.
    if output != seal:
        raise ValueError("inconsistent fallback seal")
    return unsigned + signature + bytes(2) + guarantees + available + bytes(3)


def exercise(n, level):
    """Check all four trie commitments independently, including accumulation."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as d:
        path = Path(d)
        (path / "author").mkdir()
        fn = producer(path / "author", level)
        (path / "db").mkdir()
        db = durable.library(path / "db", level)
        file = path / "branch.sqlite"
        engine = native(path, ROOT / "build/conformance", level, full=n == 1023)
        header, state = genesis(n)
        # Persist only a genesis matching the independent commitment.
        if engine.start(header, state) != header[32:64]:
            raise ValueError("genesis commitment mismatch")
        durable.restore(db, engine, header, file, n == 1023)
        # Exercise rejection before any producer can be asked to sign.
        try:
            next_block(engine, n, 2, producer=fn)
        # Genesis cannot supply the prior report anchor.
        except ValueError as error:
            # Distinguish the targeted rejection from unrelated build failures.
            if str(error) != "unexpected parent slot":
                raise
        # A successfully sealed report on genesis violates this fixture contract.
        else:
            raise ValueError("accepted missing slot one")
        # Check the imported guarantee against the actual accumulation result.
        for slot in (1, 2, 3):
            wire = next_block(engine, n, slot, producer=fn)
            after, root = engine.step(wire, slot)
            # A matching root alone does not establish a complete restored map.
            if root != commitment(list(after.items())):
                raise ValueError("posterior commitment mismatch")
            durable.restore(db, engine, wire, file, n == 1023)
            # The first guarantee follows the header and three count bytes.
            if slot == 2:
                report_hash = digest(wire[300:731])
            print(level, slot, len(wire), len(after), root.hex(), flush=True)
        # Accumulation records the complete report digest, not only the package.
        if engine.accumulated != report_hash:
            raise ValueError("wrong accumulated report")


# Keep profile selection explicit for the larger public roster.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["tiny", "full"], default="tiny")
    args = parser.parse_args()
    # Independently build both native optimization levels.
    for level in ("-O0", "-O3"):
        exercise(6 if args.profile == "tiny" else 1023, level)
