#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent byte and transaction chain fixtures for standalone profiles."""

import ctypes as c
from hashlib import blake2b, sha256
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "verification/trie"))
from verify import build_library


def require(ok, label):
    """Keep checks enabled under optimized Python."""
    # Surface the particular failed control.
    if not ok:
        raise ValueError(label)


def digest(data):
    """Compute a local journal commitment."""
    return blake2b(data, digest_size=32).digest()


TINY = struct.pack("<IIIQQQQI", 2, 12, 3, 50000000, 1000000000, 10000000, 20000000, 32)
FULL = struct.pack("<IIIQQQQI", 341, 600, 16, 235000000, 23500000000, 47000000, 16450000000, 19200)
INSTANCE = digest(b"instance")
GENESIS = digest(b"genesis")
# Synthetic opaque node bindings differing only in public position.
BINDING = digest(b"RXN1\x00" + GENESIS)
OTHER = digest(b"RXN1\x01" + GENESIS)


def profile(fields, purpose, binding):
    """Encode the fixed domain without a terminator."""
    return sha256(b"ragnarox/node/profile/v1" + bytes([purpose]) + fields + binding).digest()


def chain(identity):
    """Construct exact zero and two linked nonempty RXT1 generations."""
    log = b""
    previous = bytes(32)
    insert = struct.pack("<BQQ", 0, 1, 1)
    # Use distinct insertions with the same independent identity throughout.
    for number, payload in enumerate((b"", insert + b"ax", insert + b"bx")):
        end = len(log) + (213 + len(payload) if number else 0)
        header = b"RXT1" + identity + struct.pack("<QQ", number, end) + previous + digest(payload)
        head = header + digest(header)
        # The zero tip is external to the log.
        if number:
            log += head + payload
        yield head, log
        previous = head[-32:]


def verify(lib):
    """Compare exact bytes and reject coherent but incompatible identities."""
    ptr, size, byte = c.c_void_p, c.c_uint64, c.c_uint8
    lib.rx_profile.argtypes = [c.c_bool, byte, ptr, size, ptr]
    lib.rx_match.argtypes = [byte, ptr, size, ptr, size]
    lib.rx_chain.argtypes = [byte, ptr, ptr, ptr, ptr, ptr, size]
    lib.rx_profile.restype = lib.rx_match.restype = lib.rx_chain.restype = c.c_bool
    out = c.create_string_buffer(32)
    # Derive both purposes for exactly the same geometry and position.
    for purpose in (1, 2):
        # Include 64-bit values exceeding 32 bits.
        for full, fields in enumerate((TINY, FULL)):
            require(lib.rx_profile(full, purpose, BINDING, 32, out), "derive")
            require(out.raw == profile(fields, purpose, BINDING), "exact digest")
        expected = profile(TINY, purpose, BINDING)
        raw = INSTANCE + GENESIS + expected + bytes(1)
        require(lib.rx_match(purpose, BINDING, 32, raw, 97), "exact identity")
        # Refuse wrong widths even with matching prefixes.
        for binding in (BINDING[:-1], BINDING + b"x"):
            require(not lib.rx_profile(False, purpose, binding, len(binding), out), "binding length")
            require(not lib.rx_match(purpose, binding, len(binding), raw, 97), "match length")
        # Compare raw mode before any truncation to one bit.
        for bad in (raw[:-1], raw + b"x", *(raw[:-1] + bytes([mode]) for mode in (1, 2, 255))):
            require(not lib.rx_match(purpose, BINDING, 32, bad, len(bad)), "wire mode or length")
        # Even a valid digest for an unrecognized purpose must fail.
        for unknown in (0, 3, 255):
            bad = raw[:64] + profile(TINY, unknown, BINDING) + bytes(1)
            require(not lib.rx_profile(False, unknown, BINDING, 32, out), "unknown purpose")
            require(not lib.rx_match(unknown, BINDING, 32, bad, 97), "unknown identity")
        # Re-seal the whole candidate chain for each alternate profile.
        for candidate in (expected, profile(TINY, 3 - purpose, BINDING), profile(TINY, purpose, OTHER),
                          profile(FULL, purpose, BINDING), sha256(TINY).digest()):
            identity = raw[:64] + candidate + bytes(1)
            valid = candidate == expected
            require(lib.rx_match(purpose, BINDING, 32, identity, 97) == valid, "profile match")
            # Verify against an independently derived generation-zero floor.
            for head, log in chain(identity):
                ok = lib.rx_chain(purpose, BINDING, INSTANCE, GENESIS, head, log, len(log))
                require(ok == valid, ("chain", purpose, len(log), candidate.hex()))


# Compile only the isolated optimized bridge.
if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        verify(build_library(Path(tmp), Path(__file__).with_suffix(".xlls"), [], level="-O3"))
    print("verified standalone purpose profiles and independent RXT1 generations 0 through 2")
