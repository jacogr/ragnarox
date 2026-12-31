# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent RXGV1 bytes and Ed25519 signatures using public test keys."""

import ctypes as c
from hashlib import blake2b, sha256
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / d) for d in ("crypto", "validator", "trie")]
from bandercheck import View, views
from edkeys import ed25519
from verify import build_library


def message(genesis, election, number, phase, voter, header, root):
    """Produce the exact local preimage without using a native codec."""
    return b"RXGV1" + genesis + struct.pack("<QQBH", election, number, phase, voter) + header + root


def exercise(check, n):
    """Cover both profile geometries, all phases and the last voter."""
    keys, _ = ed25519(n, b"")
    genesis = bytes(range(32))
    election = 0x0102030405060708
    number = (1 << 64) - 1
    voter = n - 1
    root = bytes(reversed(genesis))
    count = bytes([6]) if n == 6 else bytes([131, 255])
    epoch = 12 if n == 6 else 600
    # Include both optional markers and the maximum offender list.
    header = (bytes(100) + b"\1" + bytes(64) + count + bytes(64 * n)
              + b"\1" + bytes(33 * epoch) + bytes(98) + b"\x20" + bytes(32 * 32) + bytes(96))
    digest = blake2b(header, digest_size=32).digest()
    # Even a real provider response cannot authorize malformed framing.
    for bad_round, bad_phase, extra in ((0, 1, b""), (1, 3, b""), (1, 2, b"\0")):
        body = message(genesis, election, bad_round, bad_phase, voter, header + extra, root)
        _, signature = ed25519(1, body, first=voter)
        malformed = views(keys, genesis, body + signature, header, digest, root)
        # Compare only the decoder decision on these negative fixtures.
        if check(n, election, number, bad_phase, voter, False, malformed):
            raise ValueError("accepted signed malformed vote")
    # Verify both posterior commitments for one unchanged signed header.
    for phase in range(3):
        # Each root has its own independent provider response.
        for posterior in (root, bytes(32)):
            body = message(genesis, election, number, phase, voter, header, posterior)
            public, signature = ed25519(1, body, first=voter)
            wire = body + signature
            fields = views(keys, genesis, wire, header, digest, posterior)
            # Check every decoded field and exact native re-encoding.
            if public != keys[-32:] or not check(n, election, number, phase, voter, True, fields):
                raise ValueError(f"{n} phase {phase} round-trip failed")
            # A different electorate ID cannot reuse the same keys and signature.
            if check(n, election + 1, number, phase, voter, False, fields):
                raise ValueError("accepted another electorate")
            # Mutate each signed field independently and the response itself.
            for index in (0, 5, 37, 45, 53, 54, 56, len(body) - 33, len(body) - 1, len(body)):
                changed = wire[:index] + bytes([wire[index] ^ 1]) + wire[index + 1:]
                # Test decoding without relying on equality with the old field values.
                altered = views(keys, genesis, changed, header, digest, posterior)
                # A signature over the original fields must no longer verify.
                if check(n, election, number, phase, voter, False, altered):
                    raise ValueError(f"accepted altered byte {index}")


def main():
    """Run the same independent vectors against both native builds."""
    anchor = b"0123456789abcdefghijklmnopqrstuv"
    body = message(anchor, 17, 12, 2, 0, bytes(297), bytes(32))
    _, sig = ed25519(1, body)
    # Pin the complete wire of the public native regression vector.
    if sha256(body + sig).hexdigest() != "4cd6f34f7d5459555bec941fbd5fe3c44b20081857bebb51df8b9d5eabf1da2e":
        raise ValueError("public precommit fixture drift")
    names = ("finality", "chain", "types", "codecs", "stf")
    imports = [arg for name in names for arg in ("-I", f"rx-{name}={name}")]
    # Use a fresh shared library for each configuration.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = build_library(Path(directory), HERE / "vote.xlls", imports, level=level)
            check = lib.rx_vote
            check.argtypes = [c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint8, c.c_uint64, c.c_bool, c.POINTER(View)]
            check.restype = c.c_bool
            # Verify distinct keys out to the final validator position.
            for n in (6, 1023):
                exercise(check, n)
                print(level, n, "RXGV1 passed")


# Importing the fixture encoder never builds or signs anything.
if __name__ == "__main__":
    main()
