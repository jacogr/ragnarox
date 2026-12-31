# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare both relay hops against the public signed authoring contest."""

import argparse
import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(1, str(HERE.parents[1] / "verification/author"))
from contest import contest, exercise
from assemble import ROOT, linked, native, ed25519, fixture, bander, verify, views, View


def relay(out, root, level, n, ed, ring, tickets):
    """Check proxy selection, both stream bodies and altered inputs."""
    lib = verify.build_library(out, HERE / "ticketbridge.xlls", [],
                               level=level, libraries=(bander.build(),))
    bander.initialize(lib, root, n)
    check = lib.rx_ticket
    check.argtypes = [c.c_bool, c.c_uint64, c.POINTER(View)]
    check.restype = c.c_bool
    seed = bytes([2]) * 32
    # Compute the expected proxy independently from the public generator.
    for output, entry, _ in tickets:
        proxy = int.from_bytes(output[-4:], "big") % n
        fields = views(ed, ring, seed, entry, output, b"\1\0\0\0" + entry)
        # Higher Tiny attempts must be rejected on both wire paths.
        if not check(n == 1023, proxy, fields):
            raise ValueError(f"ticket relay failed for attempt {entry[0]}")


def main():
    """Amortize public proving over both native levels and the signed replay."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=["tiny", "full"])
    args = parser.parse_args()
    root = ROOT / "build/conformance"
    n, epoch = (6, 12) if args.profile == "tiny" else (1023, 600)
    keys = fixture(n)["keys"]
    ed, _ = ed25519(n, b"")
    ring, tickets = contest(root, n, epoch)
    attempts = {item[1][0] for item in tickets}
    # Ensure the Tiny fixture still covers the profile difference.
    if attempts != ({0, 1, 2} if n == 6 else {0, 1}):
        raise ValueError("unexpected ticket attempts")
    # Keep every linked image distinct, including the independent STF importer.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            relay(out, root, level, n, ed, ring, tickets)
            (out / "author").mkdir()
            (out / "native").mkdir()
            fn = linked(out / "author", root, level, n)
            engine = native(out / "native", root, level, full=n == 1023)
            exercise(fn, engine, n, epoch, keys, ed, ring, tickets)
            print(level, n, len(tickets), "relay and signed contest passed", flush=True)


# Imports must never start a proving request.
if __name__ == "__main__":
    main()
