# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise real signed sibling pages and ballots from the stopped slot-61 panel."""

import argparse
from pathlib import Path
import shutil
import struct
import tempfile

from panel import ROOT, read_stopped, require
from rejoin import run
from restart import decode, digest, sealed


def block(rows, slot):
    """Resolve the unique accepted block for this slot on the chosen owner."""
    matches = [key[1:] for key, link in rows.items() if len(key) == 33 and key.startswith(b"H")
               and int.from_bytes(link[160:164], "little") == slot]
    require(len(matches) == 1, ("missing or ambiguous block", slot))
    target = matches[0]
    link = sealed(rows[b"H" + target])
    _, wire = decode(rows[b"B" + target], link[64:], target, link[:32], False)
    return target, wire


def replay(binary, base, sender, peer, number, slot, winner):
    """Verify both policies on disjoint temporary copies with no signing."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as root:
        # Keep the originals closed even while constructing the replay input.
        for pin in (sender, peer):
            shutil.copytree(base / f"{pin}.closed", Path(root) / str(pin))
        rows = read_stopped(Path(root) / str(sender))
        target, body = block(rows, slot)
        accepted, other = block(rows, winner)
        require(body[:32] == other[:32] and target != accepted, "not siblings")
        voter = [1, 0, 2, 3, 4, 5][sender]
        ballot = rows[b"L" + struct.pack("<QQHB", 1, number, voter, 0)]
        require(digest(ballot[56:-96]) == target, "wrong local prevote")
        # A known sibling remains admissible. A missing sibling cannot cross finality.
        for pin, expected in ((sender, target), (peer, accepted)):
            directory = Path(root) / str(pin)
            before = read_stopped(directory)
            require((b"H" + target in before) == (pin == sender), "unexpected sibling availability")
            require(block(before, winner)[0] == accepted, "different selected child")
            output, events = run(binary, base, pin, directory, target, accepted, body, ballot)
            require(output == expected, "wrong native path")
            require(len(events) % 6 == 0 and all(tag == 200 for tag in events[::6]),
                    "unexpected event outside head samples")
            require(read_stopped(directory) == before, "replay modified storage")
        print(f"slots {slot}/{winner} donor {sender} receiver {peer} passed", flush=True)


def main():
    """Require the stopped run with these two specific forks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("base", type=Path)
    args = parser.parse_args()
    # The round-18 fork was known only to pin one.
    for peer in (0, 2, 3, 4, 5):
        replay(args.binary.resolve(), args.base.resolve(), 1, peer, 18, 43, 42)
    replay(args.binary.resolve(), args.base.resolve(), 5, 1, 34, 60, 61)


# Importing the fixture must not open an archive.
if __name__ == "__main__":
    main()
