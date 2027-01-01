# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise exact released-ballot replay independently of live network timing."""

from contextlib import closing
import ctypes as c
from pathlib import Path
import shutil
import sqlite3
import tempfile

from response import rows
from retained import HERE, ROOT, Voter, bind, build_library, require, jump, signed
from live import packet, digest


def configure(image):
    """Match the native sender and historical read bridge."""
    bind(image)
    ptr, size = c.c_void_p, c.c_uint64
    image.rx_box_size.argtypes = []
    image.rx_box_size.restype = size
    image.rx_stall.argtypes = [ptr, ptr, size]
    image.rx_stall.restype = c.c_bool
    image.rx_demote.argtypes = [ptr, ptr, size, size]
    image.rx_demote.restype = c.c_bool
    image.rx_cold.argtypes = [ptr, ptr]
    image.rx_cold.restype = c.c_bool
    image.rx_replay.argtypes = [ptr, ptr, ptr]
    image.rx_replay.restype = c.c_int64


def history(image, path, stop=None):
    """Release one ballot, then advance across a real signed gap to round 34."""
    v = Voter(image, path)
    jump(v, 2, 1)
    # A delayed quorum on the change block installs the second voting set.
    for voter in range(5):
        # Both signed phases belong to the outgoing electorate.
        for phase in (1, 2):
            v.send(signed(voter, phase, 3))
    v.delayed(2)
    v.status(3, 1, 1)
    v.begin(5, target=4, election=1)
    # An interrupted publisher leaves a reservation without a retained L wire.
    if stop == "pending":
        v = v.reopen()
        v.begin(5, refused=True)
    # A recorded response can also survive without a local admission.
    else:
        v.record()
        # The completed guard must still prevent signing the same address.
        if stop == "completed":
            v = v.reopen()
            v.begin(5, refused=True)
    wire = signed(5, 1, 4, election=1)
    # Only the uninterrupted path publishes the signed local vote.
    if stop is None:
        v.release()
        v.send(wire)
    proof = packet(33, True, head=3, election=1)
    v.apply(5, proof)
    v.apply(3, proof)
    v.status(3, 1, 34)
    v.close()
    return wire


def stall(image, wire):
    """Keep the original generation and ticket attached to the oldest release."""
    box = (c.c_uint64 * ((image.rx_box_size() + 7) // 8))()
    require(image.rx_stall(box, wire, len(wire)), "stall")
    return box


def replay(image, path, wire):
    """Lose a pending ticket and recover the same bytes from an independent reopen."""
    before = rows(path)
    box = stall(image, wire)
    v = Voter(image, path, False)
    # Wrong signer or position must fail before any mutation.
    for voter, pin in ((5, 1), (2, 5), (1, 2)):
        saved = bytes(box)
        require(not image.rx_demote(v.obj, box, voter, pin) and bytes(box) == saved, "wrong signer")
    damaged = stall(image, wire[:-1] + bytes([wire[-1] ^ 1]))
    saved = bytes(damaged)
    require(not image.rx_demote(v.obj, damaged, 5, 5) and bytes(damaged) == saved, "resident mismatch")
    require(image.rx_demote(v.obj, box, 5, 5), "verified demotion")
    v = v.reopen()
    require(image.rx_cold(v.obj, box), "cold interval")
    output = c.create_string_buffer(2318)
    # The previous round has no local release in either phase.
    for _ in range(2):
        require(image.rx_replay(v.obj, box, output) == 0, "invented prior vote")
    n = image.rx_replay(v.obj, box, output)
    require(n == len(wire) and output.raw[:n] == wire, "different released bytes")
    # No local phase two and no local signatures in the skipped rounds.
    for _ in range(63):
        require(image.rx_replay(v.obj, box, output) == 0, "invented release")
    require(image.rx_replay(v.obj, box, output) == -2, "unexpected extra ballot")
    v.close()
    require(rows(path) == before, "replay modified storage")


def refuse(image, path, wire):
    """Preserve the sender and destination on failed demotion or recovery."""
    before = rows(path)
    v = Voter(image, path, False)
    box = stall(image, wire)
    saved = bytes(box)
    require(not image.rx_demote(v.obj, box, 5, 5) and bytes(box) == saved, "unsafe demotion")
    require(image.rx_cold(v.obj, box), "cold setup")
    output = c.create_string_buffer(bytes([17]) * 2318, 2318)
    # Empty previous-round positions precede the damaged first round.
    for _ in range(2):
        require(image.rx_replay(v.obj, box, output) == 0, "invented prior vote")
    saved = bytes(box)
    require(image.rx_replay(v.obj, box, output) == -1, "unsafe cold replay")
    require(bytes(box) == saved and output.raw == bytes([17]) * 2318, "mutated sender")
    v.close()
    require(rows(path) == before, "failed replay modified storage")


def corrupt(image, source, out, wire):
    """Keep a stalled sender and all durable rows unchanged on refusal."""
    data = rows(source)
    key, = [k for k in data if k.startswith(b"G")]
    raw = data[key]
    damaged = raw[:-33] + bytes([raw[-33] ^ 1])
    # Each fault uses an independent stopped store.
    for index, value in enumerate((None, raw[:-1], raw[:150] + digest(raw[:150]), damaged + digest(damaged))):
        path = out / f"broken-{index}"
        shutil.copyfile(source, path)
        with closing(sqlite3.connect(path)) as db:
            # Missing and damaged bindings are independent failure cases.
            if value is None:
                db.execute("delete from rx where k=?", (key,))
            # A pending or malformed record cannot authorize retransmission.
            else:
                db.execute("update rx set v=? where k=?", (value, key))
            db.commit()
        refuse(image, path, wire)
    ballot, = [k for k, v in data.items() if k.startswith(b"L") and v == wire]
    # The independent manifest detects a deleted row even if G also disappears.
    for index, keys in enumerate(((ballot,), (ballot, key), (ballot[:17],))):
        path = out / f"deleted-{index}"
        shutil.copyfile(source, path)
        with closing(sqlite3.connect(path)) as db:
            db.executemany("delete from rx where k=?", [(k,) for k in keys])
            db.commit()
        refuse(image, path, wire)
    # A second local rank cannot be selected by its order in the manifest.
    duplicate = out / "duplicate"
    shutil.copyfile(source, duplicate)
    owner = Voter(image, duplicate, False)
    owner.send(signed(5, 1, 3, election=1))
    owner.close()
    refuse(image, duplicate, wire)
    # A signed precommit alone must not make its missing prevote a cold hole.
    orphan = out / "orphan"
    shutil.copyfile(source, orphan)
    owner = Voter(image, orphan, False)
    owner.send(signed(5, 2, 3, number=33, election=1))
    owner = owner.reopen()
    box = stall(image, wire)
    require(image.rx_cold(owner.obj, box), "orphan setup")
    saved = bytes(box)
    output = c.create_string_buffer(2318)
    require(image.rx_replay(owner.obj, box, output) == -1, "skipped orphan precommit")
    require(bytes(box) == saved and not any(output.raw), "orphan changed sender")
    owner.close()
    # Stop on either side of the response write, before the L transaction.
    for stop, size in (("pending", 182), ("completed", 246)):
        path = out / stop
        history(image, path, stop)
        data = rows(path)
        require(len(data[key]) == size and ballot not in data, "unexpected crash state")
        refuse(image, path, wire)


def main():
    """Run isolated native checks against the pinned SQLite build."""
    # Repeat all signing and reboot controls at both levels.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
            out = Path(temp)
            flags = ["-I", "rx-live=verification/finality", "-Dnode_continuous", "-Dnode_release_window"]
            image = build_library(out, HERE / "pressure.xlls", flags, level=level,
                                  libraries=(ROOT / "build/storage/sqlite3.o",))
            configure(image)
            path = out / "signed"
            wire = history(image, path)
            replay(image, path, wire)
            corrupt(image, path, out, wire)
            print(level, "verified demotion and cold replay passed", flush=True)


# Imports must never create a fixture.
if __name__ == "__main__":
    main()
