# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare generated justifications with independent compact bytes."""

import ctypes as c
from pathlib import Path
import tempfile

from proof import BLOCKS, HEADERS, IDS, ROOT, View, build_library, cohort, digest, proof, signed, views
from vote import ed25519, message


def exercise(check, n):
    """Cover both geometries and distinguish construction failures from invalid fixtures."""
    keys, all_votes = cohort(n, 2)
    need = 5 if n == 6 else 683
    yes = all_votes[:need]
    headers = dict(zip(IDS, HEADERS))

    def expect(items, selected=None, *, limit=1024, cap=133303, boundary=4):
        """Pass signed descriptors in delivery order and require the exact expected bytes."""
        expected = b"" if selected is None else proof(selected)
        count = 0 if selected is None else len({item[:2] for item in selected})
        inputs = [item + headers[item[2:34]] for item in items]
        fields = views(keys, IDS[0], *BLOCKS, expected, *inputs)
        result = check(n, len(items), limit, cap, boundary, fields)
        # Native setup and decoder failures have a distinct negative status.
        if result != count:
            raise ValueError(f"{n} voters, {len(items)} statements, expected {count}, got {result}")

    expect(yes[::-1], yes, limit=need, cap=len(proof(yes)))
    expect(yes[:-1])
    # Keep exhaustive malformed and reordered cases on Tiny.
    if n != 6:
        return
    expect(all_votes[::-1], all_votes)
    expect(all_votes, limit=5)
    expect(yes, cap=len(proof(yes)) - 1)
    expect(yes + yes, yes)
    expect([signed(5, 3)] + yes, yes)
    expect(yes[:-1] + [signed(5, 3)])
    # An alternate posterior is potential only until a second target arrives.
    alt = signed(5, 2, root=bytes(32))
    expect(yes + [alt], yes)
    expect(yes[:-1] + [alt])
    pair = sorted([alt, all_votes[5]])
    expect(all_votes + [alt], yes + pair)
    expect([alt] + all_votes, yes + pair)
    expect(all_votes + [alt], limit=6)
    expect(all_votes + [alt, signed(5, 3)], yes + pair)
    expect(all_votes + [alt, signed(0, 3)])
    # Sort a two-branch pair and include both votes even if one dissents.
    fork = sorted([signed(0, 3), yes[0]])
    expect(fork[::-1] + yes[1:], fork + yes[1:])
    # All ignored statements must still authenticate.
    bad = alt[:-1] + bytes([alt[-1] ^ 1])
    expect(yes + [bad])
    expect(all_votes + [alt, bad])
    expect(yes + [signed(5, 3, 1)])
    # Verify scope on surplus votes even with a quorum for the boundary.
    direct = [signed(i, 1) for i in range(5)]
    expect(direct, direct, boundary=1)
    expect(direct + [alt], boundary=1)
    unknown = HEADERS[3][:-1] + b"\x01"
    headers[digest(unknown)] = unknown
    body = message(IDS[0], 19, 7, 2, 5, unknown, bytes(32))
    signature = ed25519(1, body, first=5)[1]
    expect(yes + [(5).to_bytes(2, "little") + digest(unknown) + bytes(32) + signature])


def main():
    """Run the same independent vectors against both native builds."""
    names = ("finality", "chain", "types", "codecs", "stf")
    imports = [arg for name in names for arg in ("-I", f"rx-{name}={name}")]
    # Keep each optimized image in its own directory.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = build_library(Path(directory), Path(__file__).with_suffix(".xlls"), imports, level=level)
            check = lib.rx_build
            check.argtypes = [*([c.c_uint64] * 5), c.POINTER(View)]
            check.restype = c.c_int64
            # Verify the exact threshold for each supported profile.
            for n in (6, 1023):
                exercise(check, n)
                print(level, n, "generated commits passed", flush=True)


# Imports do not run the external test signer.
if __name__ == "__main__":
    main()
