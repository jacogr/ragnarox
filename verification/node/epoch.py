# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Sign and replay a Tiny epoch boundary with different staging and pending keys."""

import ctypes as c
from pathlib import Path
import shutil
import struct
import sys
import tempfile

from public import ROOT, anchor, field
from reportbranch import bander, commitment, digest, genesis, key, native, verify, views

sys.path.insert(1, str(ROOT / "verification/author"))
from assemble import linked, propose
from contest import draw
from tickets import issue


def require(condition, message):
    """Keep checks enabled under optimized Python."""
    # Abort on the first mismatch before reusing a signed parent.
    if not condition:
        raise ValueError(message)


def fixture(path):
    """Commit a fresh private test anchor without changing the normal RXN1 pin."""
    _, state = genesis(6)
    roster = state[key(8)]
    members = [roster[1 + i * 336:1 + (i + 1) * 336] for i in range(6)]
    ring, _ = issue(path, 6, bytes(32), [])
    state[key(4)] = roster + ring + state[key(4)][len(roster) + 144:]
    state[key(7)] = bytes([6]) + members[1] + members[0] + b"".join(members[2:])
    root = commitment(list(state.items()))
    header = bytes(32) + root + bytes(233)
    record = (b"RXB1" + struct.pack("<II", 2, 12) + digest(header) + root
              + field(header) + field(b"") * 2 + struct.pack("<Q", len(state))
              + b"".join(k + field(v) for k, v in sorted(state.items())))
    print("anchor", digest(header).hex())
    return header, state, members, record + digest(record)


def exercise(path, level):
    """Cross from the final slot of epoch zero to the first slot of epoch one."""
    srs = path / "stf/safrole/zcash-srs-2-11-uncompressed.bin"
    srs.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin", srs)
    header, state, members, record = fixture(path)
    engine = native(path, path, level)
    require(engine.start(header, state) == header[32:64], "wrong initial root")
    (path / "author").mkdir()
    signer = linked(path / "author", path, level, 6)
    fields = [record]
    # The genesis fallback schedule assigns slot eleven to identity zero.
    for slot in (11, 12):
        history = engine.state[key(6)][:64]
        author = 0 if slot == 11 else draw(history[32:], 0, 6)
        wire = propose(signer, engine, 6, slot, members[author][:32], author)
        expected = bytes(2)
        # GP header.tex commits both entropy values and ordered public key pairs.
        if slot == 12:
            pairs = b"".join(members[i][:64] for i in (1, 0, 2, 3, 4, 5))
            expected = bytes([1]) + history + bytes([6]) + pairs + bytes(1)
        require(wire[100:100 + len(expected)] == expected, "epoch marker mismatch")
        after, root = engine.step(wire, slot)
        require(root == commitment(list(after.items())), "posterior root mismatch")
        require(after[key(9)] == after[key(8)] == state[key(8)], "active keys changed")
        pending = state[key(8 if slot == 11 else 7)]
        require(after[key(4)].startswith(pending), "wrong pending roster")
        fields.extend((wire, root))
        print(level, slot, root.hex())
    fields.extend((b"RXN1" + bytes(1) + anchor(), b"RXN1" + bytes(1) + record))
    (path / "node").mkdir()
    image = verify.build_library(path / "node", Path(__file__).with_suffix(".xlls"), [],
                                 level=level, libraries=(bander.build(), ROOT / "build/network/librx_transport.so"))
    bander.initialize(image, path, 6)
    check = image.rx_epoch
    check.argtypes = [c.c_void_p]
    check.restype = c.c_bool
    require(check(views(*fields)), "signed epoch manager mismatch")
    # Change one pending key byte inside the signed marker without changing the root.
    bad = fields.copy()
    bad[3] = bad[3][:166] + bytes([bad[3][166] ^ 1]) + bad[3][167:]
    require(not check(views(*bad)), "accepted damaged epoch marker")
    read = image.rx_pending_roster
    read.argtypes = [c.c_void_p]
    read.restype = c.c_bool
    pins = [item[32:64] for item in members]
    contest = after[key(4)]
    require(read(views(state[key(8)], contest, *pins)), "valid contest refused")
    duplicate = contest[:1] + contest[337:673] + contest[337:]
    unknown = contest[:33] + bytes(32) + contest[65:]
    destination = contest[:209] + bytes([1]) + contest[210:]
    # A valid tuple prefix cannot authorize a malformed or unpinned roster.
    for bad in (duplicate, unknown, destination, contest[:-1], contest + bytes(1)):
        require(not read(views(state[key(8)], bad, *pins)), "invalid contest accepted")
    print(level, "pending roster and slot-13 policy after slot-12 finality verified")


def main():
    """Use a separate linked native image per optimization level."""
    # Compare identical fixture inputs across independent native builds.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            exercise(Path(directory), level)


# Keep signing and compilation out of imports.
if __name__ == "__main__":
    main()
