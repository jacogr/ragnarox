# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent Tiny CE 138 proof and interpolation checks for the RXD1 fixture."""

from functools import reduce
from hashlib import blake2b
from operator import xor
from struct import pack, unpack


def require(condition, reason):
    """Keep every check enabled with optimized Python."""
    # A rejected receipt must never contribute bytes to the decoded package.
    if not condition:
        raise ValueError(reason)


def digest(value):
    """Use the Gray Paper's 32-byte BLAKE2b digest."""
    return blake2b(value, digest_size=32).digest()


def prove(root, assurers, row):
    """Read the exact tagged path and return the authenticated core-one position."""
    peer, request, chunk, proof = row
    require(peer in assurers, "unsigned assurer")
    position = (assurers[peer] + 3) % 6
    require(request == root + pack("<H", position), "CE 138 target")
    require(len(chunk) == 90, "audit chunk width")
    path = []
    offset, count, index = 0, 6, position
    # Trace the ceiling split from the root to this owner's leaf.
    while count > 1:
        middle = (count + 1) // 2
        right = index >= middle
        siblings = middle if right else count - middle
        raw = siblings == 1
        require(proof[offset:offset+1] == bytes([raw]), "sibling tag")
        width = 64 if raw else 32
        path.append((right, proof[offset+1:offset+1+width]))
        offset += 1 + width
        # The right child's index is relative to the end of the left subtree.
        if right:
            index -= middle
        count -= siblings
    require(proof[offset:] == bytes(33), "tagged empty export root")
    value = digest(chunk) + bytes(32)
    # A leaf is a raw pair of hashes. Only internal nodes get the node prefix.
    for right, sibling in reversed(path):
        value = digest(b"node" + (sibling + value if right else value + sibling))
    require(value == root, "erasure root")
    return position


# GP v0.8.1 erasure coding appendix, Cantor vectors in increasing bit order.
BASIS = (1, 0xACCA, 0x3C0E, 0x163E, 0xC582, 0xED2E, 0x914C, 0x4012,
         0x6C98, 0x10D8, 0x6A72, 0xB900, 0xFDB8, 0xFB34, 0xFF38, 0x991E)


def polynomial(word):
    """Express one little-endian wire word in the polynomial basis."""
    return reduce(xor, (v for i, v in enumerate(BASIS) if word & (1 << i)), 0)


def multiply(a, b):
    """Multiply directly modulo x^16 + x^5 + x^3 + x^2 + 1."""
    value = 0
    # Accumulate each selected coefficient and reduce the shifted multiplicand.
    while b:
        # Only set bits contribute a term.
        if b & 1:
            value ^= a
        a = (a << 1) ^ (0x1002D if a & 0x8000 else 0)
        b >>= 1
    return value


def inverse(value):
    """Use the field's multiplicative order to divide Lagrange weights."""
    require(value, "repeated point")
    result = 1
    # Evaluate value^65534 by repeated squaring.
    for bit in bin(65534)[2:]:
        result = multiply(result, result)
        # Accumulate the low bit of the current exponent prefix.
        if bit == "1":
            result = multiply(result, value)
    return result


def weight(points, x, target):
    """Evaluate the basis polynomial for x at one original position."""
    result = 1
    # The denominator excludes the selected point itself.
    for y in points:
        # All other points must vanish in this basis polynomial.
        if x != y:
            term = multiply(polynomial(target ^ y), inverse(polynomial(x ^ y)))
            result = multiply(result, term)
    return result


def recover(root, assurers, rows):
    """Interpolate three original chunks independently of the native decoder."""
    chunks = {3: bytes(90)}
    # Tiny pads the three original points to four before evaluating parity.
    for row in rows:
        index = prove(root, assurers, row)
        x = index if index < 3 else index + 1
        require(x not in chunks, "duplicate position")
        chunks[x] = row[2]
    require(len(chunks) == 4, "insufficient shards")
    words = [tuple(map(polynomial, unpack("<45H", chunk))) for chunk in chunks.values()]
    output = bytearray()
    # Compute one weight vector per output position, shared across all stripes.
    for target in range(3):
        factors = [weight(chunks, x, target) for x in chunks]
        # Each stripe contributes one word of the original contiguous chunk.
        for stripe in zip(*words):
            value = reduce(xor, map(multiply, factors, stripe))
            output.extend(pack("<H", WIRE[value]))
    require(output[265:] == bytes(5), "nonzero erasure padding")
    return bytes(output[:265])


# Map field elements back to the wire basis without using native log tables.
WIRE = {polynomial(i): i for i in range(65536)}
