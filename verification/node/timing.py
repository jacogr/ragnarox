# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check same-turn reservation time after a signed jump and voter remap."""

from contextlib import closing
import ctypes as c
from pathlib import Path
import sqlite3
import struct
import tempfile

from retained import HERE, ROOT, Voter, bind, build_library, packet, require
from live import KEYS


def build(out, level, *, window=None, instrument=None):
    """Use the native voter with a fixed clock, disconnected transport and stopped signer."""
    source = (ROOT / "node/voter.xlls").read_text()
    # Redirect only the external effects of this isolated voting turn.
    for module in ("rx-node:public", "rx-network:evidence", "rx-node:rosters"):
        require(source.count(module) == 1, module)
        source = source.replace(module, "rx-clock:clock")
    (out / "voter.xlls").write_text(source)
    (out / "clock.xlls").write_text((HERE / "clock.xlls").read_text())
    # The independent structural fixture has its own live coordinator namespace.
    for source_name, target_name in (("live.xlls", "structural.xlls"), ("voter_core.xlls", "voter_core.xlls")):
        history = (ROOT / "verification/finality" / source_name).read_text()
        (out / target_name).write_text(history.replace("%Live", "%Structural").replace("@live.", "@structural."))
    flags = ["-I", f"rx-clock={out}"]
    # The support comparison keeps the same isolated signer and six identities.
    if window is not None:
        flags.append("-Dnode_continuous")
        # Only the extended owner tests the negative precommit shortcut.
        if window:
            flags.append("-Dnode_release_window")
    # Apply optional fault injection only to the isolated voter and test bridge.
    bridge = instrument(out, flags) if instrument else HERE / "timing.xlls"
    image = build_library(out, bridge, flags,
                          level=level, libraries=(ROOT / "build/storage/sqlite3.o",))
    bind(image)
    ptr, size = c.c_void_p, c.c_uint64
    image.rx_clock_size.restype = size
    image.rx_timing.argtypes = [ptr, ptr, c.c_char_p, size, size, size, c.c_bool]
    image.rx_timing.restype = c.c_int64
    return image


def exercise(image, path, head, sample, direct):
    """Require both the volatile acquisition result and its exact durable key."""
    v = Voter(image, path)
    scratch = (c.c_uint64 * ((image.rx_clock_size() + 7) // 8))()
    wire = packet(2, True, head=head)
    result = image.rx_timing(v.obj, scratch, wire, len(wire), head, sample, direct)
    v.close()
    with closing(sqlite3.connect(path)) as db:
        rows = dict(db.execute("select k, v from rx"))
    # Count every local vote reservation and watermark across all signing keys.
    votes = [key for key in rows if len(key) == 50 and key.startswith(b"G")]
    marks = [key for key in rows if len(key) == 33 and key.startswith(b"W")]
    expected = int(sample == 1400)
    require(result == len(votes) == len(marks) == expected, (head, sample, direct, result, votes, marks))
    # Position changes on handoff, but the original signing key must stay pinned.
    if expected:
        election, number = (1, 1) if head else (0, 3)
        phase = struct.pack("<QQB", election, number, 1)
        signer = KEYS[64:96]
        require(votes == [b"G" + signer + phase] and marks == [b"W" + signer], "wrong signing key or round")
        vote, mark = rows[votes[0]], rows[marks[0]]
        require(len(vote) == 182 and vote[:54] == b"RXR1" + votes[0], "expected unsigned reservation")
        require(len(mark) == 91 and mark[:50] == marks[0] + phase and mark[58] == 0, "wrong watermark")


def main():
    """The ordinary prevote threshold is two 200 ms bounds after the new origin."""
    # Do not reuse a reservation from another sample or optimization level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = build(out, level)
            # Exercise one manifest in set zero and an empty new set after handoff.
            for head in (0, 3):
                # Include the stale sample, the origin and both sides of the threshold.
                for sample in (999, 1000, 1399, 1400):
                    # The normal tick and direct entry must agree about acquisition.
                    for direct in (False, True):
                        exercise(image, out / f"{head}-{sample}-{direct}", head, sample, direct)
            print(level, "same-turn signing clock passed", flush=True)


# Imports must not reserve any votes.
if __name__ == "__main__":
    main()
