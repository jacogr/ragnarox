# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay an interrupted Tiny checkpoint on disposable copies without sockets."""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from panel import read_stopped, require
from restart import decode, digest, sealed


def run(binary, base, index, directory, *frames):
    """Use only the original public pin, signed blocks and recovered packets."""
    pin = (base / f"{index}.rxn").read_bytes()
    data = b"".join(struct.pack("<I", len(f)) + f for f in (pin, *frames))
    result = subprocess.run([binary, directory / "node.sqlite"], input=data,
                            capture_output=True, timeout=60, check=True)
    require(len(result.stderr) % 16 == 0, "partial callback")
    return result.stdout, [tag for tag, _ in struct.iter_unpack("<QQ", result.stderr)]


def donor(binary, base, i, directory):
    """Compare every reconstructed packet with the signer's own stopped rows."""
    source = base / f"{i}.closed"
    initial = read_stopped(source)
    shutil.copytree(source, directory)
    body, calls = run(binary, base, i, directory)
    require(not calls and read_stopped(directory) == initial, "cold donor changed")
    packets = []
    # Each signer has two phases per set and one catch-up proof.
    for _ in range(5):
        size, = struct.unpack_from("<Q", body)
        require(0 < size <= 4096 and len(body) >= 8 + size, "missing historical packet")
        packets.append(body[8:8+size])
        body = body[8+size:]
    require(not body, "trailing packet")
    # Pins zero and one exchange voting positions at the change.
    for j in (0, 1, 3, 4):
        election = int(j >= 3)
        voter = [1, 0, 2, 3, 4, 5][i] if election else i
        slot = voter + (j % 3) * 6
        address = b"L" + struct.pack("<QQHB", election, 1 if election else 14, slot, 0)
        require(packets[j] == initial[address], "changed CE 241")
    proof = packets[2]
    require(proof[:5] == b"RXGC1" and struct.unpack_from("<QQ", proof, 37) == (0, 14), "scope")
    pos = 181
    # Match each compact target and signature against a retained individual ballot.
    for phase in range(2):
        count, = struct.unpack_from("<H", proof, pos)
        pos += 2
        require(count in (5, 6), "incomplete phase")
        # Never borrow a signature from the next set or another round.
        for _ in range(count):
            voter, = struct.unpack_from("<H", proof, pos)
            ballot = initial[b"L" + struct.pack("<QQHB", 0, 14, voter + phase * 6, 0)]
            require(proof[pos+2:pos+130] == digest(ballot[56:-96]) + ballot[-96:], "changed CE 243")
            pos += 130
    require(pos == len(proof), "trailing proof")
    return packets


def replay(binary, base):
    """Exercise the earlier-round jump or same-round ballots, then the new set."""
    with tempfile.TemporaryDirectory(dir=base.parent) as tmp:
        folder = Path(tmp)
        senders = [donor(binary, base, i, folder / str(i)) for i in range(5)]
        archive = read_stopped(base / "0.closed")
        blocks = {}
        # The signed branch is independent of the interrupted database.
        for key in archive:
            # Only the two missed descendants are supplied.
            if key.startswith(b"H") and len(key) == 33:
                link = sealed(archive[key])
                slot = int.from_bytes(link[160:164], "little")
                # Decode the canonical stored wire, including all body counts.
                if slot in (24, 25):
                    _, wire = decode(archive[b"B" + key[1:]], link[64:], key[1:], link[:32], False)
                    blocks[slot] = wire
        directory = folder / "5"
        shutil.copytree(base / "stopped", directory)
        before = read_stopped(directory)
        election, number = struct.unpack_from("<QQ", before[b"F"], 37)
        require(election == 0 and number in (13, 14), "unexpected stopped cursor")
        inputs = [blocks[24], senders[0][2]]
        # A same-round proof must be refused even with both complete quorums.
        if number == 14:
            inputs.extend(p[j] for j in (0, 1) for p in senders)
        inputs.append(blocks[25])
        inputs.extend(p[j] for j in (3, 4) for p in senders)
        output, calls = run(binary, base, 5, directory, *inputs)
        require(not output and calls == [3, 4] * (number - 12), "unexpected local callback")
        after = read_stopped(directory)
        require(after[b"M"][140:172] == archive[b"M"][140:172], "missing finality")
        require(struct.unpack_from("<QQ", after[b"F"], 37) == (1, 2), "missing next round")
        require(all(after[k] == v for k, v in before.items() if k.startswith(b"G")), "changed vote")
        print(base, number, "offline replay through 25", calls)


# Never start a native probe on import.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("base", type=Path)
    args = parser.parse_args()
    replay(args.binary.resolve(), args.base.resolve())
