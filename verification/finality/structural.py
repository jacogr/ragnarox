# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the five structural Tiny headers without calling a signer."""

from hashlib import blake2b
from pathlib import Path
import struct
import sys

sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "chain"))
from signed import commitment


def digest(data):
    """Hash exact header or state bytes independently of the native code."""
    return blake2b(data, digest_size=32).digest()


# OpenSSL Keccak-256 of ASCII peak followed by octets 0 through 63.
BELT = bytes.fromhex("ef40ec5ce7167a71a56697757bd4ccdec43eb8485d09928ced272976c9a7b733")
PEAKS = [bytes(32), BELT, bytes([2])*32, BELT, bytes([4])*32]


def fixture_key(slot, index):
    """Provide distinct structural BLS bytes for each entry."""
    return bytes([16*slot + index + 1])*144


def fork(key, keys):
    """Yield header, root, validator chapter, roster and history for each branch point."""
    headers, roots = [], []
    # The changed electorate swaps two positions, retaining all six identities.
    for slot, parent in enumerate((0, 0, 0, 1, 3)):
        positions = range(6) if slot < 3 else (0, 2, 1, 3, 4, 5)
        roster = [key(slot, i) for i in positions]
        chapter = bytes([6]) + b"".join(bytes(32) + keys[i*32:i*32+32] + bls + bytes(128)
                                        for i, bls in zip(positions, roster))
        prefix = digest(headers[parent]) + roots[parent] if slot else bytes(64)
        headers.append(prefix + bytes(32) + struct.pack("<I", slot) + bytes(197))
        # Slots one and three have equal superpeaks with different belts and keys.
        belt = b"\x02\x01" + bytes(range(32)) + b"\x01" + bytes(range(32, 64)) if slot == 3 else b"\x01\x01" + PEAKS[slot]
        record = digest(headers[-1]) + PEAKS[slot] + bytes(32) + struct.pack("<I", slot) + bytes(1)
        history = b"\x01" + record + belt if slot else bytes(2)
        roots.append(commitment([(bytes([3]) + bytes(30), history), (bytes([8]) + bytes(30), chapter)]))
        yield headers[-1], roots[-1], chapter, b"".join(roster), history
