# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent local enrollment manifest encoding and linked proof checks."""

import ctypes as c
from hashlib import blake2b
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / d) for d in ("crypto", "trie")]
from bandercheck import View, views
from verify import build_library

RELEASE = ROOT / "build/bls/release"
GENESIS = bytes(range(32))
# Trusted test configuration for the two complete fixture manifests.
PINS = {
    6: bytes.fromhex("f5b42c02bafa6fcc09f91c6cd6c9258bb8e4e011627adbe9c8be2adad17bd14d"),
    1023: bytes.fromhex("f08803a10d372e65f1b37b4fce81c3be0e8b835cfa5fb378260d573ba868be3e"),
}


def digest(data):
    """Match the local 32-byte BLAKE2b pin."""
    return blake2b(data, digest_size=32).digest()


def le(value):
    """Encode the unsigned position or entry count."""
    return value.to_bytes(2, "little")


def signer(index):
    """Request only a public test identity and keep its key and proof."""
    request = le(index) + b"jam_beefy" + bytes(32)
    reply = subprocess.check_output([RELEASE / "examples/public"], input=request)
    # Reject mismatched example executables before unpacking.
    if len(reply) != 368:
        raise ValueError("unexpected test signer response")
    return reply[:144], reply[256:]


def manifest(keys, entries):
    """Encode independently of native registry code, including invalid orders."""
    roster = digest(b"RXBR1" + b"".join(keys))
    return (b"RXBE1" + GENESIS + roster + le(len(entries))
            + b"".join(le(i) + key + proof for i, key, proof in entries))


def exercise(lib):
    """Check all proof views, including untouched output on failure."""
    native = lib.rx_enroll
    native.argtypes = [c.c_bool, c.c_uint64, c.c_uint64, c.POINTER(View)]
    native.restype = c.c_bool
    a, pa = signer(0)
    b, pb = signer(1022)
    zero = bytes(144)
    cases = 0

    def check(keys, wire, expected=None, *, pin=None, genesis=GENESIS, capacity=None):
        """Compare every native output to the independently predicted bytes."""
        nonlocal cases
        n = len(keys)
        # Deliberately re-pin malformed local fixtures to reach semantic checks.
        trusted = digest(wire) if pin is None else pin
        slots = [trusted] * n if expected is None else [expected.get(i, b"") for i in range(n)]
        fields = views(genesis, trusted, wire, *keys, *slots)
        cases += 1
        # The bridge must match both the status and the complete slot array.
        if not native(expected is not None, n, n if capacity is None else capacity, fields):
            raise AssertionError(f"enrollment case {cases} failed")

    # The last position and any unlisted positions must work at either limit.
    for n in (6, 1023):
        keys = [a] + [zero] * (n - 2) + [b]
        first, last = (0, a, pa), (n - 1, b, pb)
        wire = manifest(keys, [first, last])
        check(keys, wire, {0: pa, n - 1: pb}, pin=PINS[n])
        check(keys, manifest(keys, [last]), pin=PINS[n])
        check(keys, wire[:69] + le(65535) + wire[71:])
        check(keys, bytes(72 + n * 258))
        check(keys, manifest(keys, [last]), {n - 1: pb})
        check(keys, wire, capacity=n - 1)
        check(keys, wire, genesis=bytes(32))
        check(keys, wire, pin=digest(wire[:-1]))
        check(keys, wire, pin=digest(wire)[:-1])
        check(keys[::-1], wire)
        check(keys, wire[:-1])
        check(keys, wire + b"!")
        check(keys, b"?" + wire[1:])
        check(keys, manifest(keys, []))
        check(keys, manifest(keys, [last, first]))
        check(keys, manifest(keys, [first, first]))
        check(keys, manifest(keys, [(n, a, pa)]))
        check(keys, manifest(keys, [(0, b, pb)]))
        check(keys, manifest(keys, [(1, zero, pa)]))
        check(keys, manifest(keys, [first, (n - 1, b, pa)]))
        changed = keys.copy()
        changed[1] = a
        check(changed, wire)
        check(changed, manifest(changed, [first]))
        check(changed, manifest(changed, [last]), {n - 1: pb})
        changed[1] = a[:-1]
        check(changed, manifest(changed, [last]))
    return cases


def main():
    """Link the pinned release verifier with both native optimization levels."""
    imports = [arg for name in ("types", "codecs", "beefy", "crypto")
               for arg in ("-I", f"rx-{name}=" + {"crypto": "lib/crypto"}.get(name, name))]
    libs = [f"-L{RELEASE}", f"-Wl,-rpath,{RELEASE}", "-lrx_bls"]
    # Separate output paths avoid loader reuse between optimization levels.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = build_library(Path(directory), HERE / "registry.xlls", imports, level=level, libraries=libs)
            print(level, exercise(lib), "enrollment cases passed")


# Avoid running the linked checks when importing test helpers.
if __name__ == "__main__":
    main()
