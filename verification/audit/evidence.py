# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent signatures for delayed, mixed and conflicting statements."""

import ctypes as c
from pathlib import Path
import tempfile

from check import HERE, ROOT, View, bander, ed25519, fixture, proof, verify, views


def evidence():
    """Construct two Tiny candidate identities independently of the xllc code."""
    identity = bytes([9]) + bytes(31)
    zero, one = bytes(32), bytes([1]) + bytes(31)
    member = bytes(2) + zero
    both = member + bytes([1, 0]) + one
    context = b"jam_audit" + zero
    initial = b"jam_announce" + bytes(1) + both + identity
    later = b"jam_announce" + bytes([1])
    keys, signatures = ed25519(6, initial)
    proofs = b"".join(proof(i, context)[0] for i in range(3))
    return [
        fixture(6)["keys"], keys, proofs, signatures,
        proof(3, context + one + bytes([1]))[0],
        ed25519(5, b"jam_invalid" + zero)[1][-64:],
        ed25519(4, later + member + identity)[1][-64:],
        ed25519(4, later + both + identity)[1][-64:],
        ed25519(2, b"jam_valid" + one)[1][-64:],
        ed25519(5, b"jam_valid" + zero)[1][-64:],
        ed25519(4, later + bytes([1, 0]) + one + identity)[1][-64:],
        ed25519(4, later + identity)[1][-64:],
        ed25519(1, b"jam_valid" + one)[1][-64:],
        ed25519(3, b"jam_valid" + one)[1][-64:],
        ed25519(3, b"jam_invalid" + zero)[1][-64:],
    ]


def main():
    """Verify all signed inputs and invalidate each one in isolation."""
    path = bander.build()
    args = evidence()
    roots = [x for src in ("network", "audit", "stf", "types", "codecs", "lib/crypto")
             for x in ("-I", f"rx-{Path(src).name}={src}")]
    # Compile a separate image for each optimization level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            image = verify.build_library(Path(directory), HERE / "evidence.xlls", roots,
                                         level=level, libraries=(path,))
            fn = image.rx_evidence
            fn.argtypes = [c.POINTER(View)]
            fn.restype = c.c_bool
            # This includes duplicate, late, altered witness and conflict checks.
            if not fn(views(*args)):
                raise ValueError(f"{level} rejected valid signed evidence")
            # Modify each field independently, including the registered keys.
            for index, value in enumerate(args):
                changed = args.copy()
                changed[index] = bytes([value[0] ^ 1]) + value[1:]
                # Every field must be bound to the independently generated evidence.
                if fn(views(*changed)):
                    raise ValueError(f"{level} accepted modified field {index}")
            print(level, "signed evidence and individual mutations passed")


# Permit integration checks to reuse the independently generated vectors.
if __name__ == "__main__":
    main()
