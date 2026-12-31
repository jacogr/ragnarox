# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Linked aggregate coverage with independently assembled rosters."""

import ctypes as c
from pathlib import Path
import subprocess
import tempfile

from registry import GENESIS, ROOT, RELEASE, View, build_library, digest, le, manifest, views

HERE = Path(__file__).resolve().parent


def exercise(lib, n):
    """Compare sparse coverage, positions and manifest membership."""
    fn = lib.rx_group
    fn.argtypes = [c.c_bool, c.c_uint64, c.c_uint64, c.c_uint64, c.POINTER(c.c_uint16),
                   c.POINTER(View), c.c_void_p]
    fn.restype = c.c_bool
    msg = b"jam_beefy" + bytes(range(32))
    keys = [bytes(144)] * n
    slots = [0, 3, n - 1]
    shares, rows = [], []
    # Public identity numbers are deliberately independent of the slot index.
    for i, index in zip(slots, [7, 1, 2]):
        reply = subprocess.check_output([RELEASE / "examples/public"], input=le(index) + msg)
        # Check the public example framing before reading any field.
        if len(reply) != 368:
            raise ValueError("unexpected public signer response")
        keys[i] = reply[:144]
        shares.append(reply[144:256])
        rows.append((i, keys[i], reply[256:]))
    wire = manifest(keys, rows)
    checks = 0

    def test(combine, ok, positions, *, signatures=(), proof=b"", source=wire,
             message=msg, room=None, roster=keys):
        """Check status and preserve a separate sentinel on every refusal."""
        nonlocal checks
        checks += 1
        indices = (c.c_uint16 * len(positions))(*positions)
        out = (c.c_ubyte * 48)(*([55] * 48))
        size = len(positions) * (368 if combine else 256) if room is None else room
        fields = views(GENESIS, digest(source), source, message, proof, *roster,
                       *(list(signatures) + [b""] * 3))
        # Neither verification nor failed construction may alter the output.
        if fn(combine, n, len(positions), size, indices, fields, out) != ok:
            raise AssertionError(f"status mismatch {n} case {checks}")
        # Detect a partial publication even if the operation returned failure.
        if (not combine or not ok) and bytes(out) != bytes([55] * 48):
            raise AssertionError("unexpected output mutation")
        return bytes(out)

    proof = test(True, True, slots, signatures=shares)
    test(False, True, slots, proof=proof)
    test(False, False, slots[:-1], proof=proof)
    test(False, False, slots, proof=proof[:-1])
    test(False, False, slots, proof=proof, message=msg[:-1] + b"!")
    test(True, False, slots, signatures=shares[::-1])
    test(True, False, slots, signatures=shares[:-1])
    test(True, False, slots, signatures=shares, room=1103)
    test(False, False, slots, proof=proof, room=767)
    # A valid share can still lack permission to participate in aggregation.
    partial = manifest(keys, rows[1:])
    test(True, False, slots, signatures=shares, source=partial)
    test(False, False, slots, proof=proof, source=partial)
    short = test(True, True, slots[1:], signatures=shares[1:], source=partial)
    test(False, True, slots[1:], proof=short, source=partial)
    # A single enrolled participant requires no minimum vote threshold.
    solo = test(True, True, slots[:1], signatures=shares[:1])
    test(False, True, slots[:1], proof=solo)
    test(False, False, slots, proof=solo)
    # A valid proof from an old assignment must use the current signer order.
    changed = keys.copy()
    changed[0], changed[3] = keys[3], keys[0]
    rotated = manifest(changed, [(0, changed[0], rows[1][2]),
                                 (3, changed[3], rows[0][2]), rows[2]])
    test(False, False, slots, proof=proof, roster=changed)
    test(True, False, slots, signatures=shares, source=rotated, roster=changed)
    # The same set of keys still verifies after authenticated reassignment.
    test(False, True, slots, proof=proof, source=rotated, roster=changed)
    test(False, False, slots[:1], proof=solo, source=rotated, roster=changed)
    # No empty, repeated, descending, disabled or out-of-range signer lists.
    for bad in ([], [0, 0], slots[::-1], [1], [n]):
        test(False, False, bad, proof=proof)
        test(True, False, bad, signatures=shares)
    return checks


def main():
    """Exercise each bridge independently against the pinned provider."""
    imports = [arg for name in ("types", "codecs", "beefy", "crypto", "storage", "merkle", "chain")
               for arg in ("-I", f"rx-{name}=" + {"crypto": "lib/crypto"}.get(name, name))]

    libs = [f"-L{RELEASE}", f"-Wl,-rpath,{RELEASE}", "-lrx_bls"]
    # Separate paths avoid loader reuse between builds.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = build_library(Path(directory), HERE / "group.xlls", imports, level=level, libraries=libs)
            print(level, sum(exercise(lib, n) for n in (6, 1023)), "group cases passed")


# Avoid running the linked checks when importing test helpers.
if __name__ == "__main__":
    main()
