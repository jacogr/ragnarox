# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Signed Tiny dispute proposals and state transition checks."""

import ctypes as c
from pathlib import Path
import tempfile

from check import HERE, ROOT, View, digest, ed25519, verify, views


def examples():
    """Sign every domain independently of the xllc assembly code."""
    wire = bytearray(393)
    wire[68], wire[273], wire[309] = 6, 1, 1
    target = digest(wire)
    public, guarantees = ed25519(6, b"jam_guarantee" + target)
    positive = ed25519(6, b"jam_valid" + target)[1]
    negative = ed25519(6, b"jam_invalid" + target)[1]
    keys = [public[i:i + 32] for i in range(0, len(public), 32)]
    # A bad verdict has two new culprits, one prior offender and one repeated
    # marker key. A good verdict requires a negative fault. Wonky has neither.
    for count, marker, prior in ((1, b"".join(sorted(keys[:2])) + keys[0], keys[2]),
                                 (5, keys[5], b""), (3, b"", b"")):
        votes = positive[:count * 64] + negative[count * 64:]
        yield count, [bytes(wire), target, public, guarantees, votes, marker, prior]


def main():
    """Run fresh and evidence-only proposals through the existing STF."""
    roots = [x for src in ("audit", "stf", "types", "codecs")
             for x in ("-I", f"rx-{Path(src).name}={src}")]
    cases = list(examples())
    # Separate the optimized image from the debug one.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            image = verify.build_library(Path(directory), HERE / "disputes.xlls", roots, level=level)
            fn = image.rx_dispute
            fn.argtypes = [c.POINTER(View), c.c_uint64, c.c_bool]
            fn.restype = c.c_bool
            # A previously wonky target cannot carry supplementary evidence.
            for count, args in cases:
                # Every fresh target must reach Disputes admission.
                if not fn(views(*args), count, False):
                    raise ValueError(f"{level} rejected fresh verdict with {count} positives")
                # Definitive decisions still allow previously unrecorded evidence.
                if count != 3 and not fn(views(*args), count, True):
                    raise ValueError(f"{level} rejected new evidence with {count} positives")
            count, args = cases[0]
            # Mutate one guarantee credential, then one vote.
            for field in (3, 4):
                changed = args.copy()
                changed[field] = bytes([args[field][0] ^ 1]) + args[field][1:]
                # Neither altered statement may be admitted.
                if fn(views(*changed), count, False):
                    raise ValueError(f"{level} accepted modified evidence {field}")
            print(level, "signed verdicts, evidence-only proposals and assignment updates passed")


# Avoid building the verification image when importing fixture data.
if __name__ == "__main__":
    main()
