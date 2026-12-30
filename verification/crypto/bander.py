# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build and initialize the optional Bandersnatch verifier for linked checks."""

import ctypes as c
import hashlib
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "lib" / "crypto" / "bandersnatch" / "Cargo.toml"
SRS = "1d7d27e4f5f3c6190989bea58803180d3e19f725a57069392a405ac78b233c7d"


def build():
    """Return the absolute cdylib path, never downloading during verification."""
    target = ROOT / "build" / "bandersnatch"
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline",
                    "--manifest-path", MANIFEST, "--target-dir", target], cwd=ROOT, check=True)
    suffix = "dylib" if sys.platform == "darwin" else "so"
    return target / "release" / ("librx_bandersnatch." + suffix)


def initialize(lib, root, capacity):
    """Pin the exact vector SRS independently of the Rust digest check."""
    data = (root / "stf/safrole/zcash-srs-2-11-uncompressed.bin").read_bytes()
    # Both profiles use the same SRS, with different ring capacities.
    if len(data) != 590320 or hashlib.sha256(data).hexdigest() != SRS:
        raise ValueError("unexpected Safrole SRS")
    # Resolve through the linked consumer. Cargo may copy the library on macOS.
    lib.rx_bander_init.argtypes = [c.c_uint64, c.c_void_p, c.c_uint64]
    lib.rx_bander_init.restype = c.c_uint8
    # The consumer owns the loaded dependency for the entire replay.
    if lib.rx_bander_init(capacity, data, len(data)) != 1:
        raise ValueError("Bandersnatch setup failed")
