# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise actual sparse set-one releases with all receipts initially withheld."""

import ctypes as c
import struct
import tempfile
from pathlib import Path

from retained import HERE, ROOT, Voter, jump, packet, require, signed
from live import KEYS, Output, digest, target
from response import rows
from timing import build


def instrument(out, flags):
    """Supply a disconnected transport and the independent test signature."""
    voter = out / "voter.xlls"
    source = voter.read_text()
    # Restrict the fixture substitutions to the isolated timing build.
    for original, replacement in (
        ("&import <rx-clock:clock> { @public.ed }", ""),
        ("deciding: i1, hints:", "fixture: [64 x i8], deciding: i1, hints:"),
        ("define private i1 @vote.rotate(", "define i1 @vote.rotate("),
        ("&try @public.ed(~f/position, %key, ~request, ~sig)\n\t%now = &try(success) @node.now()",
         "~sig = ~f/fixture\n\t%now = add i64 ~f/stamp, 1"),
    ):
        require(source.count(original) == 1, original)
        source = source.replace(original, replacement)
    voter.write_text(source)
    (out / "clock.xlls").write_text((HERE / "sparse_clock.xlls").read_text())
    bridge = out / "sparse.xlls"
    bridge.write_text((HERE / "timing.xlls").read_text() + "\n" + (HERE / "sparse.xlls").read_text())
    return bridge


def bind(image):
    """Describe the signed tick and isolated transport callbacks."""
    ptr, size = c.c_void_p, c.c_uint64
    image.rx_sparse.argtypes = [ptr, ptr, c.c_char_p, size, size, c.c_char_p]
    image.rx_sparse.restype = c.c_bool
    image.rx_offer.argtypes = [ptr, size, size, c.c_bool, size, ptr, ptr]
    image.rx_offer.restype = c.c_int64
    image.rx_restart.argtypes = [ptr, ptr]
    image.rx_restart.restype = c.c_bool


def proof(number):
    """Advance with both phases from the five other authorities at the base."""
    wire = packet(number, True, 3, election=1)[:181]
    # The local authority is position one after the change.
    for phase in (1, 2):
        wire += struct.pack("<H", 5)
        # Bind every external signature to the independently chosen target.
        for voter in (0, 2, 3, 4, 5):
            signature = signed(voter, phase, 3, number=number, election=1)[-64:]
            wire += struct.pack("<H", voter) + target(3) + signature
    return wire


def scratch(image):
    """Keep the live coordinator aligned and separate from the structural owner."""
    return (c.c_uint64 * ((image.rx_clock_size() + 7) // 8))()


def fill(owner):
    """Jump between prevotes until four releases exceed resident capacity."""
    jump(owner, 2, 1)
    # Complete the change through a signed delayed commitment.
    for voter in (0, 1, 3, 4, 5):
        # The predecessor needs both phases in its retained history.
        for phase in (1, 2):
            owner.send(signed(voter, phase, 3))
    owner.delayed(2)
    owner.status(3, 1, 1)
    live = scratch(owner.lib)
    # Keep every lane disconnected across each catch-up.
    for index in range(68):
        number = 2 * index + 1
        data = proof(number - 1) if index else b""
        signature = signed(1, 1, 4, number=number, election=1)[-64:]
        require(owner.lib.rx_sparse(owner.obj, live, data, len(data), index, signature), number)
    return live


def evidence(path):
    """Match the ordered completed reservations to the exact local retained wires."""
    data = rows(path)
    votes = {}
    local = {}
    # Recover independently of volatile queue indexes or proof contents.
    for key, raw in data.items():
        # Include every reservation so an unexpected signer or phase fails.
        if len(key) == 50 and key.startswith(b"G"):
            election, number, phase = struct.unpack("<QQB", key[33:])
            require(key[1:33] == KEYS[64:96] and election == phase == 1, "wrong local intent")
            require(len(raw) == 246 and raw[-32:] == digest(raw[:-32]), "incomplete reservation")
            votes[number] = raw
        # The local replacement voter has slot one and precommit slot seven.
        if len(key) == 20 and key.startswith(b"L"):
            election, number, slot, rank = struct.unpack("<QQHB", key[1:])
            # Exclude remote and predecessor records.
            if election == 1 and slot in (1, 7):
                require(slot == 1 and rank == 0, "unexpected local phase or second rank")
                local[number] = raw
    require(votes.keys() == local.keys() == set(range(1, 136, 2)), "missing sparse release")
    # Match the signed message, completed response and independently generated fixture.
    for number, wire in local.items():
        raw = votes[number]
        require(wire == signed(1, 1, 4, number=number, election=1), number)
        require(raw[118:150] == digest(wire[:-64]) and raw[150:214] == wire[-64:], "wrong intent")
    return [local[number] for number in sorted(votes)]


def drain(image, live, expected, cold=False):
    """Replace a link in flight, reject a retry and confirm the exact ordered stream."""
    state = (c.c_uint64 * 5)()
    output = Output()
    generation = 1
    ticket = 0
    now = 0

    def turn(accepted=False):
        """One offer, verified gap or result per call."""
        nonlocal now
        now += 200
        kind = image.rx_offer(live, generation, ticket, accepted, now, c.byref(output), state)
        require(kind in (0, 241, 243), ("sender", kind, now, list(state)))
        return kind

    delivered = []
    holes = 0
    failures = 0
    # Bound the cold permutation and the shorter live traversal.
    for _ in range(400):
        ticket += 1
        kind = turn()
        # A hole neither submits a packet nor consumes a live demotion.
        if kind == 0:
            require(state[4] == 0, "gap ticket")
            holes += 1
            # Reconnect during a gap without resetting the delivery address.
            if holes == 1:
                generation += 1
            continue
        require(state[4] == ticket, "wrong pending ticket")
        prior = list(state[:4])
        # A proof has an independent buffer and cannot retire a ballot.
        if kind == 243:
            require(turn(True) == 0 and list(state[:4]) == prior, "proof credit")
            continue
        wire = output.read()
        require(wire == expected[len(delivered)], ("wire order", len(delivered)))
        # A late success from the previous connection and a negative retry both fail.
        if failures < 2:
            # Invalidate the issuing connection while its result is outstanding.
            if failures == 0:
                generation += 1
            require(turn(failures == 0) == 0 and list(state[:4]) == prior, "false credit")
            failures += 1
            continue
        require(turn(True) == 0 and state[4] == 0, "unretired ticket")
        delivered.append(wire)
        # No release may remain after the final matching receipt.
        if len(delivered) == len(expected):
            break
    require(delivered == expected and failures == 2, "incomplete delivery")
    require(holes == (201 if cold else 9), ("hole count", holes))
    require(list(state[:4]) == [0, 0, 0, 1 if cold else 64], "unconsumed addresses")
    require(turn() == 0, "duplicate offer")


def exercise(image, path):
    """Check withheld receipts, full delivery and independent cold recovery."""
    owner = Voter(image, path)
    live = fill(owner)
    before = rows(path)
    expected = evidence(path)
    drain(image, live, expected)
    owner = owner.reopen()
    cold = scratch(image)
    require(image.rx_restart(owner.obj, cold), "cold restore")
    drain(image, cold, expected, cold=True)
    owner.close()
    require(rows(path) == before, "delivery changed durable rows")


def main():
    """Run the same signed release sequence at both supported levels."""
    # Keep each compiler image and SQLite store isolated.
    for level in ("-O3", "-O0"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = build(out, level, window=True, instrument=instrument)
            bind(image)
            exercise(image, out / "signed")
            print(level, "68 sparse releases, reconnect and restart passed", flush=True)


# Imports must not start a build.
if __name__ == "__main__":
    main()
