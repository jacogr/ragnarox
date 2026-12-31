# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise authenticated Tiny audit journal admission and replay."""

import ctypes as c
from pathlib import Path
import tempfile

from public import ROOT
from reportbranch import bander, ed25519, fixture, proof, verify, views

HERE = Path(__file__).resolve().parent


def exercise(path, level):
    """Sign the one-report duty and judgment with the public validator zero."""
    report = bytes([9]) + bytes(31)
    header = bytes(31) + bytes([7])
    keys, vote = ed25519(6, b"jam_valid" + report)
    _, signature = ed25519(1, b"jam_announce\x00\x01\x00" + report + header)
    draw, _ = proof(0, b"jam_audit" + bytes(32))
    packet = b"RXAA1" + header + bytes(5) + draw + signature
    fields = views(*(keys[i:i+32] for i in range(0, 192, 32)),
                   fixture(6)["keys"][:32], vote[:64], packet)
    image = verify.build_library(path, HERE / "statements.xlls", [],
                                 level=level, libraries=(bander.build(),))
    image.rx_statements.argtypes = [c.c_void_p]
    image.rx_statements.restype = c.c_bool
    # Require atomic rejection and successful ordered replay in the same store.
    if not image.rx_statements(fields):
        raise ValueError("unexpected audit journal admission or replay")
    print(level, "local release order, cross-fork rejection and remote relay passed")


# Keep the linked prover and native verification outside routine CI.
if __name__ == "__main__":
    # Cover both native optimization levels.
    for optimization in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            exercise(Path(directory), optimization)
