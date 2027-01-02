# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check unsigned Tiny CE 138 inputs without an archive, signer or listener.

After make setup, run python3 -B verification/network/test_receipt_decoder.py.
"""

from functools import reduce
from itertools import combinations
from operator import xor
from pathlib import Path
import struct
import tempfile
import unittest

from receipts import ROOT, decoder, reconstruct
from shardproof import WIRE, digest, multiply, polynomial, weight


def columns(bundle):
    """Extend three original chunks with Tiny parity at field positions four to six."""
    # Complete the third chunk and supply the implicit all-zero fourth point.
    padded = bundle + bytes(5) + bytes(90)
    words = struct.unpack("<180H", padded)
    chunks = [padded[i:i + 90] for i in range(0, 270, 90)]
    # Interpolate each two-byte stripe with the independent Python field routines.
    for point in range(4, 7):
        factors = [weight(range(4), x, point) for x in range(4)]
        values = []
        # The same weights apply to all 45 stripes of this parity column.
        for stripe in range(45):
            terms = (multiply(polynomial(words[x * 45 + stripe]), w) for x, w in enumerate(factors))
            values.append(WIRE[reduce(xor, terms)])
        chunks.append(struct.pack("<45H", *values))
    return chunks


def tree(chunks):
    """Return a balanced root and one tagged path per column, in wire order."""
    # A leaf pairs its chunk hash with the empty export root and terminates the path.
    if len(chunks) == 1:
        return digest(chunks[0]) + bytes(32), [bytes(33)]
    middle = (len(chunks) + 1) // 2
    left, first = tree(chunks[:middle])
    right, last = tree(chunks[middle:])
    # Prepend the opposite sibling, tagging raw leaves separately from internal hashes.
    paths = [bytes([len(right) == 64]) + right + path for path in first]
    paths.extend(bytes([len(left) == 64]) + left + path for path in last)
    return digest(b"node" + left + right), paths


def fields(root, bundle, keys):
    """Frame the minimum one-item assignment for core one at slot two."""
    roster = b"\x06" + b"".join(bytes(32) + key + bytes(272) for key in keys)
    # Name six shards and no exports. The empty context includes its prerequisite count.
    spec = digest(bundle) + struct.pack("<I", len(bundle)) + root + struct.pack("<H", 6) + bytes(34)
    # Core one, empty authorizer hash, gas, trace and lookup, one empty successful digest.
    context = bytes(169)
    work_digest = bytes(4 + 32 + 32 + 8) + bytes(2 + 5)
    report = spec + context + b"\x01" + bytes(32 + 3) + b"\x01" + work_digest
    # Credential slots carry distinct indices and zero placeholders. Only framing is tested.
    credentials = b"\x02" + struct.pack("<H", 0) + bytes(64) + struct.pack("<H", 1) + bytes(64)
    assignment = b"\x00\x01" + report + struct.pack("<I", 2) + credentials + struct.pack("<I", 2)
    return [bytes(32), roster, assignment]


class ReceiptDecoder(unittest.TestCase):
    """Exercise the same Python entry and reconstruction checks as offline receipts."""

    def test_unsigned(self):
        """Recover original, parity-only and mixed thresholds, including damaged controls."""
        # One no-import item with nonzero refinement and accumulation gas.
        wire = bytearray(265)
        wire[207] = 1
        wire[244] = 22
        wire[252] = 7
        bundle = bytes(wire)
        chunks = columns(bundle)
        root, proofs = tree(chunks)
        keys = [bytes([i + 1]) * 32 for i in range(6)]
        assurers = {key: i for i, key in enumerate(keys)}
        # Core one rotates ownership by three positions in the six-validator roster.
        rows = [(keys[(i + 3) % 6], root + struct.pack("<H", i), chunk, proofs[i])
                for i, chunk in enumerate(chunks)]
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            decode = decoder(Path(directory), "-O3", fields(root, bundle, keys))
            # Each transcript starts with two partial frames before a fresh threshold set.
            for indices in combinations(range(6), 3):
                with self.subTest(indices=indices):
                    frames = rows[:2] + [rows[i] for i in indices]
                    self.assertEqual(reconstruct(decode, root, assurers, frames, bundle), bundle)


# Importing this fixture must never compile or execute a bridge.
if __name__ == "__main__":
    unittest.main()
