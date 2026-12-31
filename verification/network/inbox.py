# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public CE 141 fixtures for the loopback transport."""

from hashlib import blake2b

from adapter import ed25519


def assurance(full: bool) -> bytes:
    """Sign the last core under the last prior validator for each profile."""
    parent = bytes(range(32))
    index, cores = (1022, 341) if full else (5, 2)
    payload = parent + (1 << (cores - 1)).to_bytes((cores + 7) // 8, "little")
    message = b"jam_available" + blake2b(payload, digest_size=32).digest()
    return payload + ed25519(1, message, first=index)[1]
