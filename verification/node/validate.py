# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare native signed import with independent Tiny commitments."""

import ctypes as c
from pathlib import Path
import shutil
import tempfile

from public import ROOT, anchor
from reportbranch import package, bander, commitment, digest, genesis, native, next_block, producer, verify, views

HERE = Path(__file__).resolve().parent


def exercise(path, level):
    """Build the public three-block report branch without supplying posterior state to the node."""
    srs = path / "stf/safrole/zcash-srs-2-11-uncompressed.bin"
    srs.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin", srs)
    engine = native(path, path, level)
    engine.start(*genesis(6))
    (path / "producer").mkdir()
    produce = producer(path / "producer", level)
    wires, roots = [], []
    # Each child uses its own locally computed parent commitment.
    for slot in (1, 2, 3):
        # Capture the work input against the slot-one service state.
        if slot == 2:
            bundle = package(engine)
        wire = next_block(engine, 6, slot, producer=produce)
        state, root = engine.step(wire, slot)
        # Compare with the independent Python trie before using this result.
        if commitment(list(state.items())) != root:
            raise ValueError("unexpected state root")
        wires.append(wire)
        roots.append(root)
    report = digest(wires[1][300:731])
    (path / "node").mkdir()
    image = verify.build_library(path / "node", HERE / "validate.xlls", [],
                                 level=level, libraries=(bander.build(),))
    bander.initialize(image, path, 6)
    image.rx_node_validate.argtypes = [c.c_void_p]
    image.rx_node_validate.restype = c.c_bool
    # In this no-marker Tiny header the final byte of the seal is at offset 296.
    damaged = bytearray(wires[-1])
    damaged[296] ^= 1
    fields = views(b"RXN1" + bytes(1) + anchor(), *wires, *roots, report, bytes(damaged))
    # The native bridge independently checks each ceiling and the released core.
    if not image.rx_node_validate(fields):
        raise ValueError("native validation mismatch")
    print(level, roots[-1].hex(), "signed import and report release passed")
    return wires, roots, bundle


# Keep process and native library builds out of routine CI.
if __name__ == "__main__":
    # Exercise both native code generation levels.
    for optimization in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            exercise(Path(directory), optimization)
