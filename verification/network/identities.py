#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Emit deterministic public JAM loopback fixtures, never operational secrets."""

from itertools import groupby
from pathlib import Path
import sys

sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "validator"))
from edkeys import ed25519, ed25519_batch


# Keep the historical certificate bytes stable across library versions.
def der(tag, content):
    """Wrap one fixture field using the shortest DER length encoding."""
    size = len(content)
    # DER stores short lengths directly in the first octet.
    if size < 128:
        return bytes([tag, size]) + content
    # Longer fixture lengths require one or two big-endian octets.
    width = 1 if size < 256 else 2
    return bytes([tag, 128 + width]) + size.to_bytes(width, "big") + content


ED25519 = der(0x30, bytes.fromhex("06032b6570"))
# Retain the original rcgen common name and fixed 1975–4096 validity interval.
NAME = der(0x30, der(0x31, der(0x30, bytes.fromhex("0603550403") + der(12, b"rcgen self signed cert"))))
VALIDITY = der(0x30, der(23, b"750101000000Z") + der(24, b"40960101000000Z"))


# Derive the exact lowercase name checked by the transport at bind time.
def dns(key):
    """Read the validator key in little-endian five-bit groups with zero padding."""
    value = int.from_bytes(key, "little")
    alphabet = b"abcdefghijklmnopqrstuvwxyz234567"
    # The final alphabet index carries only the high bit of the last byte.
    return b"e" + bytes(alphabet[value >> bit & 31] for bit in range(0, 256, 5))


# Share the signed layout between canonical fixtures and deliberate pin mismatches.
def body(key, serial, names):
    """Encode the signed portion of a v3 certificate with the given DNS SANs."""
    # The leading zero keeps serials 128 through 255 positive.
    number = der(2, serial.to_bytes(1 if serial < 128 else 2, "big"))
    subject_key = der(0x30, ED25519 + der(3, b"\0" + key))
    extensions = b""
    # Allow missing and duplicate names for the invalid pin tests.
    if names:
        san = der(0x30, b"".join(der(0x82, name) for name in names))
        extensions = der(0xa3, der(0x30, der(0x30, bytes.fromhex("0603551d11") + der(4, san))))
    return der(0x30, der(0xa0, der(2, b"\x02")) + number + ED25519 + NAME + VALIDITY + NAME + subject_key + extensions)


# Keep the outer signature algorithm identical to the one in the signed body.
def certificate(message, signature):
    """Attach the Ed25519 signature as an integral number of bytes."""
    return der(0x30, message + ED25519 + der(3, b"\0" + signature))


# Reuse the validator signer while preserving repeated and out-of-order requests.
def records(indices):
    """Batch consecutive positions without signing the gaps in sparse requests."""
    # A constant difference from the ordinal identifies one consecutive run.
    for _, run in groupby(enumerate(indices), lambda item: item[1] - item[0]):
        positions = [index for _, index in run]
        first = positions[0]
        public, _ = ed25519(len(positions), b"", first=first)
        # Split the packed public keys before deriving each certificate name.
        keys = [public[i:i+32] for i in range(0, len(public), 32)]
        # Pair each key with its one-based serial before signing the whole run.
        messages = [body(key, index + 1, [dns(key)]) for index, key in zip(positions, keys)]
        _, signatures = ed25519_batch(messages, first=first)
        # Reproduce the Tiny seed convention and its full-width extension.
        for i, index in enumerate(positions):
            # Only the six Tiny positions repeat a single byte.
            seed = bytes([index + 1]) * 32 if index < 6 else (index + 1).to_bytes(4, "little") * 8
            private = der(0x30, der(2, b"\0") + ED25519 + der(4, der(4, seed)))
            yield keys[i], private, certificate(messages[i], signatures[64*i:64*i+64])


# Keep the executable interface compatible with existing loopback drivers.
def main(args):
    """Accept only public positions and frame each record with three LE16 lengths."""
    positions = []
    # Match the unsigned decimal CLI, including repeated positions.
    for arg in args:
        digits = arg.removeprefix("+")
        # Reject Python-specific numeric syntax and out-of-profile indices.
        if not digits.isascii() or not digits.isdecimal() or int(digits) >= 1023:
            raise SystemExit("expected a public fixture index from 0 to 1022")
        positions.append(int(digits))
    # Preserve caller order across separate signing batches.
    for record in records(positions):
        # Frame the raw key, PKCS#8 and certificate independently.
        for field in record:
            sys.stdout.buffer.write(len(field).to_bytes(2, "little") + field)


# Importing the fixture helpers must not emit binary data.
if __name__ == "__main__":
    main(sys.argv[1:])
