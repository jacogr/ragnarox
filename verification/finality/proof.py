# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Construct signed compact proofs independently of the native round engine."""

import ctypes as c
from functools import cache
from hashlib import blake2b
from pathlib import Path
import struct
import tempfile

from vote import ROOT, View, views, message, build_library
from edkeys import ed25519, ed25519_batch

HERE = Path(__file__).resolve().parent


def digest(data):
    """Match the signed header identity in accepted history."""
    return blake2b(data, digest_size=32).digest()


ROOTS = [bytes([i + 1]) * 32 for i in range(4)]
HEADERS = [bytes(297)]
# Position two extends one. Position three is a sibling of one.
for slot, parent in enumerate((0, 1, 0), 1):
    HEADERS.append(digest(HEADERS[parent]) + ROOTS[parent] + bytes(32)
                   + struct.pack("<I", slot) + bytes(197))
IDS = [digest(header) for header in HEADERS]
BLOCKS = [part for pair in zip(HEADERS, ROOTS) for part in pair]


def target(at):
    """Compact references still include the posterior commitment."""
    return IDS[at] + ROOTS[at]


def entry(index, at, signature, root=None):
    """A phase list omits the common round and set ID."""
    return struct.pack("<H", index) + IDS[at] + (ROOTS[at] if root is None else root) + signature


@cache
def signed(index, at, phase=2, root=None):
    """Make one independent branch or alternate-root vote."""
    raw = message(IDS[0], 19, 7, phase, index, HEADERS[at], ROOTS[at] if root is None else root)
    _, signature = ed25519(1, raw, first=index)
    return entry(index, at, signature, root)


@cache
def cohort(n, phase):
    """Bind each voter position to a distinct message and public identity."""
    messages = [message(IDS[0], 19, 7, phase, i, HEADERS[2], ROOTS[2]) for i in range(n)]
    keys, signatures = ed25519_batch(messages)
    items = [entry(i, 2, signatures[64 * i:64 * (i + 1)]) for i in range(n)]
    return keys, items


def counted(items):
    """Encode the exact list length including both votes of any equivocator."""
    return struct.pack("<H", len(items)) + b"".join(items)


def proof(commits, votes=None, *, base=0, head=1):
    """Produce either domain with independently selected endpoints."""
    kind = b"RXGJ1" if votes is None else b"RXGC1"
    prefix = kind + IDS[0] + struct.pack("<QQ", 19, 7) + target(base) + target(head)
    return prefix + (b"" if votes is None else counted(votes)) + counted(commits)


def exercise(check, n):
    """Exercise exact thresholds and separate failed setup from refused proofs."""
    need = 5 if n == 6 else 683
    keys, post = cohort(n, 2)
    _, pre = cohort(n, 1)
    yes = post[:need]
    votes = pre[:need]

    def expect(wire, count=0, *, catchup=False, base=0, boundary=4, public=keys,
               cursor=0, finalized=0, reverse=False, precommitted=False, retained=b""):
        """Require a complete native round trip and independent support count."""
        fields = views(public, IDS[0], *BLOCKS, wire, retained)
        got = check(n, base, boundary, catchup, cursor, finalized, reverse if catchup else precommitted, fields)
        # Native setup and re-encoding failures return minus one.
        if got != count:
            raise ValueError(f"{n} {wire[:5]} {len(wire)} bytes expected {count}, got {got}")

    expect(proof(yes), need)
    expect(proof(yes[:-1]))
    expect(proof(yes, votes), need, catchup=True)
    expect(proof(yes[:-1], votes), catchup=True)
    expect(proof(yes, votes[:-1]), catchup=True)
    # Adoption requires the deepest common candidate and a later round.
    jump = proof(yes, votes, head=2)
    expect(jump, 8, cursor=6, catchup=True)
    # The smaller fixture covers malformed evidence without repeated Full verification.
    if n != 6:
        return
    wire = proof(yes)
    expect(wire + b"\0")
    expect(wire[:-1])
    expect(wire, catchup=True)
    expect(proof(yes, votes))
    expect(wire, public=keys[:32] + keys[:32] + keys[64:])
    expect(wire, boundary=1)
    expect(wire, boundary=2, count=need)
    expect(proof(yes, base=1, head=2), base=1, boundary=1, count=need)
    expect(proof(yes, base=1, head=2))
    expect(proof(yes, head=3))
    expect(proof(yes[::-1]))
    expect(proof(votes))
    expect(proof(yes, yes), catchup=True)
    expect(proof([signed(0, 1)] + yes[1:]), need)
    expect(proof([signed(0, 1)] + yes[1:], head=2))
    expect(proof(yes, base=3, head=2), base=3)
    expect(proof(yes + yes[-1:]))
    expect(proof([signed(0, 3)] + yes[1:]))
    dissent = signed(5, 3)
    expect(proof(yes + [dissent]))
    expect(proof(yes + [dissent], votes), need, catchup=True)
    expect(proof(yes[1:] + [dissent], votes), catchup=True)
    # A same-header pair with different roots is one equivocation.
    alternate = signed(0, 2, root=bytes(32))
    pair = sorted([alternate, yes[0]])
    expect(proof(pair + yes[1:]), need)
    expect(proof(pair + yes[1:], votes), need, catchup=True)
    # Both signatures must be valid even when one vote has the canonical root.
    for at in (0, 1):
        damaged = pair.copy()
        damaged[at] = damaged[at][:-1] + bytes([damaged[at][-1] ^ 1])
        expect(proof(damaged + yes[1:]))
    expect(proof(pair + yes[1:-1]))
    expect(proof([alternate] + yes[1:]))
    expect(proof(pair[::-1] + yes[1:]))
    expect(proof(pair + [signed(0, 3)] + yes[1:]))
    other = sorted([signed(1, 3), yes[1]])
    expect(proof(pair + other + yes[2:]))
    # Preserve both pairs for round safety checks. Voter zero in precommits
    # and voter one in prevotes together exceed the Tiny fault budget.
    split = votes[:1] + sorted([signed(1, 3, 1), votes[1]]) + votes[2:]
    fork = sorted([signed(0, 3), yes[0]]) + yes[1:]
    expect(proof(fork, split), need, catchup=True)
    # One voter equivocating in both phases remains within the limit.
    same = sorted([signed(0, 3, 1), votes[0]]) + votes[1:]
    expect(proof(fork, same), need, catchup=True)
    # Reject unsafe evidence even with only five positions and two extra votes.
    expect(proof(yes, sorted([signed(0, 3, 1), votes[0]]) +
                 sorted([signed(1, 3, 1), votes[1]]) + votes[2:]), catchup=True)
    # A standalone proof needs no prevotes, including after a cursor jump.
    commit = proof(yes, head=2)
    expect(commit, cursor=6, precommitted=True)
    expect(commit, cursor=7)
    expect(commit, 2, cursor=7, precommitted=True)
    expect(commit, 2, cursor=8)
    expect(commit, cursor=8, finalized=2)
    expect(commit, cursor=8, finalized=3)
    expect(proof(yes), cursor=8, finalized=2)
    expect(proof(yes), cursor=8, finalized=1, boundary=1)
    expect(jump, cursor=7, catchup=True)
    expect(jump, cursor=8, catchup=True)
    expect(jump, cursor=6, finalized=3, catchup=True)
    expect(jump, cursor=6, boundary=1, catchup=True)
    expect(jump, 8, cursor=6, finalized=1, boundary=2, catchup=True)
    expect(proof(yes, votes), cursor=6, catchup=True)
    # A quorum at the parent can still extend to the child.
    parent = [signed(0, 1, 1)] + votes[1:]
    expect(proof(yes, parent), cursor=6, catchup=True)
    # Ordinary target changes between phases do not imply equivocation.
    lower = [signed(i, 1) for i in range(5)]
    expect(proof(lower, votes), 8, cursor=6, catchup=True)
    expect(proof(fork, split, head=2), cursor=6, catchup=True)
    expect(proof(fork, same, head=2), 8, cursor=6, catchup=True)
    # Local singletons on a sibling reveal a second offender only on union.
    incoming = proof(fork, votes, head=2)
    expect(incoming, 8, cursor=6, catchup=True)
    for position, expected in ((0, 8), (1, 0)):
        earlier = votes.copy()
        earlier[position] = signed(position, 3, 1)
        local = proof(yes, earlier, head=2)
        expect(incoming, expected, cursor=6, catchup=True, retained=local)
    # A local alternate root alone contributes only potential weight.
    for phase in (1, 2):
        raw = message(IDS[0], 19, 7, phase, 5, HEADERS[2], bytes(32))
        single = raw + signed(5, 2, phase, bytes(32))[-64:]
        expect(jump, 8, cursor=6, catchup=True, retained=single)
        # A matching voter position in the packet now establishes a pair.
        full = proof(post, pre, head=2)
        expect(full, 8, cursor=6, catchup=True, retained=single)
        expect(jump, 4, cursor=6, catchup=True, retained=single, reverse=True)
        expect(full, 1, cursor=6, catchup=True, retained=single, reverse=True)
        # A signed header absent from accepted history must be deferred.
        unknown = HEADERS[2][:96] + struct.pack("<I", 9) + HEADERS[2][100:]
        body = message(IDS[0], 19, 7, phase, 5, unknown, ROOTS[2])
        expect(jump, cursor=6, catchup=True, retained=body + ed25519(1, body, first=5)[1])
        # A different offender already exists in the other phase.
        cross = proof(fork + post[5:], pre, head=2) if phase == 1 else proof(post, same + pre[5:], head=2)
        expect(cross, 8, cursor=6, catchup=True)
        expect(cross, cursor=6, catchup=True, retained=single)
        # Reusing position zero in both phases remains within budget.
        earlier = message(IDS[0], 19, 7, phase, 0, HEADERS[2], bytes(32))
        shared = earlier + signed(0, 2, phase, bytes(32))[-64:]
        expect(cross, 8, cursor=6, catchup=True, retained=shared)
    # One offender across both phases is within Tiny's fault budget.
    for voter, adopted, replay in ((0, 8, 11), (1, 0, 2)):
        double = sorted([signed(voter, 2, 1, bytes(32)), votes[voter]])
        prior = votes[:voter] + double + votes[voter + 1:]
        packet = proof(pair + yes[1:], prior, head=2)
        expect(packet, need, catchup=True)
        expect(packet, adopted, cursor=6, catchup=True)
        expect(packet, replay, cursor=6, catchup=True, reverse=True)
    # Mutations of the domain, set, round, endpoints and signature fail independently.
    for index in (0, 5, 37, 45, 53, 85, 117, 149, 181, 183, 185, 217, len(wire) - 1):
        expect(wire[:index] + bytes([wire[index] ^ 1]) + wire[index + 1:])


def main():
    """Run both supported levels with identical signed fixtures."""
    names = ("finality", "chain", "types", "codecs", "stf")
    imports = [arg for name in names for arg in ("-I", f"rx-{name}={name}")]
    # Keep each optimized image in its own directory.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = build_library(Path(directory), HERE / "proof.xlls", imports, level=level)
            check = lib.rx_proof
            check.argtypes = [c.c_uint64, c.c_uint64, c.c_uint64, c.c_bool,
                              c.c_uint64, c.c_uint64, c.c_bool, c.POINTER(View)]
            check.restype = c.c_int64
            # Explicitly test both sides of each profile's threshold.
            for n in (6, 1023):
                exercise(check, n)
                print(level, n, "proofs passed", flush=True)


# Imports do not run the external test signer.
if __name__ == "__main__":
    main()
