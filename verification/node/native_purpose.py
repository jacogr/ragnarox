# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read-only purpose controls for two exact genesis transactions, never general admission."""

import ctypes as c
from hashlib import sha256
from pathlib import Path
import tempfile

from native_start import (GENESIS, GEOMETRY, ROOT, anchor, build_library, digest, expected,
                          history, le, require)

CONFIG, IDENTITY, PIN, REPLAY, LOGICAL, HISTORY, OK = range(7)
INSTANCE = digest(b"isolated purpose fixture")


def check(run, purpose, config):
    """Use independently encoded purpose, physical history and exact external receipts."""
    profile = sha256(b"ragnarox/node/profile/v1" + bytes([purpose]) + GEOMETRY + digest(config)).digest()
    identity = INSTANCE + GENESIS + profile + b"\0"
    genesis, binding = expected(config)
    batches = [genesis, binding]
    ready, canonical = history(identity, batches)
    other = b"RXN1\x01" + config[5:]

    def attempt(stage, candidate=(ready, canonical), *, cfg=config, mode=purpose, pin=None):
        """Pass explicit pins separately and verify that no immutable input was changed."""
        tip, log = candidate
        trusted = tip if pin is None else pin
        require(len(tip) == len(trusted) == 213, "fixed tip ABI")
        inputs = (cfg, INSTANCE, trusted, tip, log, canonical)
        buffers = tuple(c.create_string_buffer(raw) for raw in inputs)
        cfg_buf, instance, floor, current, data, reference = buffers
        actual = run(cfg_buf, len(cfg), mode, instance, floor, current, data, len(log), reference, len(canonical))
        require(actual == stage, (purpose, stage, actual))
        require(all(buf.raw == raw + b"\0" for buf, raw in zip(buffers, inputs)), "changed inputs")

    attempt(OK)
    attempt(CONFIG, cfg=config[:-1])
    attempt(IDENTITY, cfg=other)
    # An otherwise complete chain cannot choose its purpose, even at generation zero.
    for mode in (0, 3 - purpose, 3, 255):
        attempt(IDENTITY, mode=mode)
        attempt(IDENTITY, history(identity, []), mode=mode)
    legacy = identity[:64] + sha256(GEOMETRY).digest() + b"\0"
    attempt(IDENTITY, history(legacy, batches))
    # Rebuild the entire candidate around the wrong instance, genesis or raw mode.
    for offset, mask in ((0, 1), (32, 1), (96, 1), (96, 2), (96, 255)):
        changed = bytearray(identity)
        changed[offset] ^= mask
        attempt(IDENTITY, history(bytes(changed), batches))
    prior = history(identity, [genesis])
    attempt(PIN, pin=prior[0])
    attempt(PIN, prior, pin=ready)
    attempt(REPLAY, (ready, canonical + b"x"))
    attempt(REPLAY, (ready, canonical[:-1]))
    attempt(REPLAY, (ready, bytes([canonical[0] ^ 1]) + canonical[1:]))
    attempt(LOGICAL, prior)
    wrong = [(b"RXN1", digest(other), False)]
    fork = history(identity, [genesis, wrong])
    attempt(PIN, fork, pin=ready)
    attempt(LOGICAL, fork)
    # Restore the correct visible binding after an incompatible physical mutation.
    attempt(HISTORY, history(identity, [genesis, wrong, [(b"RXN1", digest(config), True)]]))
    attempt(HISTORY, history(identity, [genesis + binding]))
    attempt(HISTORY, history(identity, [list(reversed(genesis)), binding]))
    attempt(HISTORY, history(identity, [genesis, [(b"RXN1", digest(config), True)]]))
    # Simulate conflicting namespaces without constructing any signatures or credentials.
    for key in (b"P" + bytes(36), b"G" + bytes(40) + le(1) + b"\x01", b"W" + bytes(32),
                b"F", b"RXD1", b"unknown"):
        attempt(HISTORY, history(identity, batches + [[(key, b"unexpected", False), (key, b"", True)]]))
    attempt(OK)


def main():
    """Both matching purposes support inspection only."""
    config = b"RXN1\0" + anchor()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        lib = build_library(Path(directory), Path(__file__).with_suffix(".xlls"), [], level="-O3")
        ptr, size = c.c_void_p, c.c_uint64
        run = lib.rx_inspect
        run.argtypes = [ptr, size, c.c_uint8, ptr, ptr, ptr, ptr, size, ptr, size]
        run.restype = c.c_int64
        check(run, 1, config)
        check(run, 2, config)
        print("-O3 native genesis purpose inspection passed")


# Importing this module never starts an inspection.
if __name__ == "__main__":
    main()
