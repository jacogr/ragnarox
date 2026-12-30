# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Linked Tiny and Full selection checks, outside make check."""

import ctypes as c
from hashlib import blake2b
from pathlib import Path
import sys
import tempfile

from fixture import fixture, proof

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/crypto"))
import bander
sys.path.insert(0, str(ROOT / "verification/validator"))
from edkeys import ed25519
from bandercheck import View, views, verify


def digest(data):
    """Match the GP digest width for the shuffle and header identity."""
    return blake2b(data, digest_size=32).digest()


def selected(n, output):
    """Independent removal shuffle for the one available core."""
    pool = list(range(n // 3))
    # Filtering is deliberately after selection from all active cores.
    for i in range(min(10, len(pool))):
        word = digest(output + (i // 8).to_bytes(4, "little"))
        off = (i % 8) * 4
        at = int.from_bytes(word[off:off + 4], "little") % len(pool)
        # This fixture always places the report at index one.
        if pool[at] == 1:
            return 1
        pool[at] = pool[-1]
        pool.pop()
    return 0


def announcement(index, header, report):
    """Sign an independently constructed set with the public test seed."""
    member = b"\x01\x00" + digest(report) if report else b""
    keys, signatures = ed25519(index + 1, b"jam_announce\x00" + member + digest(header))
    return keys[-32:], signatures[-64:]


def exercise(fn, n, data, v, index):
    """Bind the block, entropy, validator and proof, including a prior resize."""
    header = data["header"]
    keys = data["keys"]
    author = int.from_bytes(header[102:104], "little")
    key = keys[32 * author:32 * (author + 1)]
    prior = keys[:32 * v]
    report = bytearray(393)
    report[68], report[273], report[309] = 6, 1, 1
    context = b"jam_audit" + data["entropy"]
    sig, output = proof(index, context)
    count = selected(v, output)
    args = [header, keys, prior, key, bytes(32), bytes(report), digest(header), context, sig]
    args.extend(announcement(index, header, report if count else None))
    # Check the sparse and empty cases independently.
    if not fn(v, index, views(*args), count):
        raise ValueError(f"rejected valid proof {n}/{v}/{index}")
    empty = args.copy()
    empty[5] = b""
    empty[9:] = announcement(index, header, None)
    # A real signature on a different set cannot authorize a subset or an extra core.
    wrong = args.copy()
    wrong[9:] = announcement(index, header, None if count else report)
    # Both signatures are valid for their respective messages.
    if fn(v, index, views(*wrong), count):
        raise ValueError("accepted signed set inconsistent with proven duties")
    # An empty set must still reject a wrong signature.
    if not fn(v, index, views(*empty), 0) or fn(v, (index + 1) % v, views(*empty), 0):
        raise ValueError("empty candidate verification mismatch")
    # Change the signed parent and the seal separately, recomputing the claimed hash.
    for at in (0, 104, len(header) - 1):
        changed = args.copy()
        changed[0] = header[:at] + bytes([header[at] ^ 1]) + header[at + 1:]
        changed[6] = digest(changed[0])
        # Acceptance here would let a different header reuse the block view.
        if fn(v, index, views(*changed), count):
            raise ValueError(f"accepted altered header byte {at}")
    # Exercise incorrect prior keys, schedule, identity, context and proof widths.
    for field in (2, 3, 4, 6, 7, 8, 9, 10):
        changed = args.copy()
        at = 32 * index if field == 2 else 0
        value = args[field]
        changed[field] = value[:at] + bytes([value[at] ^ 1]) + value[at + 1:]
        # Mutations must fail even when the expected count is zero.
        if fn(v, index, views(*changed), count):
            raise ValueError(f"accepted altered field {field}")
    args[8] = sig[:-1]
    # Truncation and out-of-bounds indices must fail closed.
    if fn(v, index, views(*args), count) or fn(v, v, views(*empty), 0):
        raise ValueError("accepted invalid width or index")


def main():
    """Link both optimization levels against the pinned verifier."""
    lib = bander.build()
    cases = {n: fixture(n) for n in (6, 1023)}
    roots = [x for path in ("audit", "stf", "types", "codecs", "lib/crypto")
             for x in ("-I", f"rx-{Path(path).name}={path}")]
    # Load separate images for each optimization level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            image = verify.build_library(Path(directory), HERE / "bridge.xlls", roots,
                                         level=level, libraries=(lib,))
            fn = image.rx_initial
            fn.argtypes = [c.c_uint64, c.c_uint64, c.POINTER(View), c.c_uint64]
            fn.restype = c.c_bool
            # Full includes a hit (6) and a miss (1022). The last case resizes.
            for n, v, index in ((6, 6, 0), (1023, 1023, 6), (1023, 1023, 1022), (1023, 6, 5)):
                exercise(fn, n, cases[n], v, index)
            print(level, "signed audit selection and rejection checks passed")


# Keep fixture imports usable without running linked tests.
if __name__ == "__main__":
    main()
