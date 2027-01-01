# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Count phase-three journal replays and check publication on signed Tiny fixtures."""

from contextlib import contextmanager
import ctypes as c
import os
from pathlib import Path
import shutil
import struct
import tempfile

from retained import HERE, ROOT, Voter, jump, packet, require, signed
from live import target
from response import rows
from support import reopen
from timing import build


def replace_once(text, old, new):
    """Reject fixture drift instead of silently losing a fault injection."""
    require(text.count(old) == 1, old)
    return text.replace(old, new)


def instrument(out, flags):
    """Instrument only the temporary isolated modules used by this test."""
    finality = out / "finality"
    shutil.copytree(ROOT / "finality", finality)
    flags.extend(["-I", f"rx-finality={finality}"])
    replay = finality / "replay.xlls"
    source = replay.read_text().replace("&import", "&import <unistd.h> { @write }\n&import", 1)
    source = replace_once(source, "~view = ~chain", """; Record one attempt and its exact catalog revision.
    ~entry: [2 x i64]
    ~entry[0] = 900
    ~entry[1] = %heads/revision
    &try icmp eq i64 &(@write(2, &addr(~entry[0]), 16)), 16
    ~view = ~chain""")
    source = replace_once(source, "&try @replay.link(", """; Count each predecessor check separately.
        ~entry[0] = 901
        &try icmp eq i64 &(@write(2, &addr(~entry[0]), 16)), 16
        &try @replay.link(""")
    replay.write_text(source)

    voter = out / "voter.xlls"
    source = replace_once(voter.read_text(), "deciding: i1,", "fault: i64, deciding: i1,")
    source = replace_once(source, "~f/deciding = true", """~f/deciding = true
    ; A recursive tick cannot move the deadline or advance transport.
    ~nested: %EvidenceSession = zeroinitializer
    %saved = ~f/tick
    &try !@vote.tick(~f, ~chain, 4, ~nested, &(add i64 %now, 500))
    &try icmp eq i64 ~f/tick, %saved""")
    # Shorten the actual postcommit read buffer after a successful durable decision.
    pos = source.index("&try @live.refresh(~f)", source.index("&if !@decision.attempt("))
    source = source[:pos] + """; Refuse the first head refresh after commit.
    &if icmp eq i64 ~f/fault, 7 { ~f/heads/best/len = 0 }
    """ + source[pos:]
    # Force only the catch-up encoding to fail, leaving the compact proof intact.
    start = source.index("define private i1 @vote.stage(")
    end = source.index("define private void @vote.publish(", start)
    stage = replace_once(source[start:end], "%wire = &try(success) @proof.encode", """%short = or i1 &(icmp eq i64 ~f/fault, 8), &(icmp eq i64 ~f/fault, 9)
    %capacity = select i1 %short, i64 1, i64 4096
    %wire = &try(success) @proof.encode""")
    stage = replace_once(stage, "&addr(~scratch[0]), 4096", "&addr(~scratch[0]), %capacity")
    voter.write_text(source[:start] + stage + source[end:])
    bridge = out / "phase3.xlls"
    bridge.write_text((HERE / "timing.xlls").read_text() + "\n" + (HERE / "phase3.xlls").read_text())
    return bridge


@contextmanager
def capture(out):
    """Keep the native binary event stream private to this process."""
    with tempfile.TemporaryFile(dir=out) as stream:
        saved = os.dup(2)
        # Native setup and cold recovery also issue journal reads.
        try:
            os.dup2(stream.fileno(), 2)
            yield stream
        # Always restore diagnostics before propagating a failed assertion.
        finally:
            os.dup2(saved, 2)
            os.close(saved)


def prepare(v, case):
    """Construct a signed local pair under either active electorate."""
    split = case in ("split", "split_write")
    election = int(not split and case not in ("handoff", "handoff_refresh"))
    # Advance through a real set change before testing a nonempty predecessor chain.
    if election:
        jump(v, 2, 1)
        # Five remote signers cover the handoff.
        for voter in (0, 1, 3, 4, 5):
            # Retain both signed phases.
            for phase in (1, 2):
                v.send(signed(voter, phase, 3))
        v.delayed(2)
        v.status(3, 1, 1)
    local = 2 - election
    head = 3 + election
    v.begin(local, target=head, election=election)
    v.record()
    v.release()
    # Withhold the sixth split prevote until the base precommit is recorded.
    for voter in range(5 if split else 6):
        v.send(signed(voter, target=2 if split and voter == 4 else head, election=election))
    v.begin(local, 2, target=0 if split else head, prior=head, election=election)
    v.record()
    v.release()
    # Exercise complete, split and unsupported precommit sets.
    for voter in ([local] if case == "insufficient" else range(6)):
        block = 0 if split and voter == local else (2 if split and voter == 5 else head)
        v.send(signed(voter, 2, block, election=election))
    # Close the split round without advancing its finalized anchor.
    if split:
        v.send(signed(5))


def proof():
    """Encode the expected six-voter catch-up independently in position order."""
    wire = packet(1, True, 4, election=1)[:181]
    # Catch-up retains both phases of the same round.
    for phase in (1, 2):
        wire += struct.pack("<H", 6)
        # Each compact entry binds its voter to the exact header and posterior.
        for voter in range(6):
            wire += struct.pack("<H", voter) + target(4) + signed(voter, phase, 4, election=1)[-64:]
    return wire


def turn(owner, live, stream, mode, status, expected, packet_bytes):
    """Compare replay revisions, predecessor counts and both visible packet slots."""
    start = stream.seek(0, 2)
    output = c.create_string_buffer(8208)
    result = owner.lib.rx_turn(live, mode, output)
    stream.seek(start)
    events = []
    # Each link must belong to the immediately preceding replay attempt.
    for tag, revision in struct.iter_unpack("<QQ", stream.read()):
        # Capture the revision even for a failed replay.
        if tag == 900:
            events.append([revision, 0])
        # Only link checks may follow an entry.
        else:
            require(tag == 901 and events and events[-1][0] == revision, "unbound replay link")
            events[-1][1] += 1
    require(result == status and events == expected, (mode, result, events))
    require(output.raw == packet_bytes.ljust(8192, b"\0") + struct.pack("<QQ", len(packet_bytes), 0),
            ("unexpected proof", mode))


def exercise(image, path, stream, case, mode, status, expected):
    """Open each case from a fresh durable snapshot and compare recovery."""
    v = Voter(image, path)
    prepare(v, case)
    v.close()
    prior = rows(path)
    v = Voter(image, path, False)
    live = reopen(v)
    visible = proof() if case == "advance" else (b"M" if mode >= 6 else b"")
    turn(v, live, stream, mode, status, expected, visible)
    # A transient short read cannot grant permission or bypass the revision gate.
    if case == "transient":
        turn(v, live, stream, 11, 3, [], b"M")
        v.send(signed(0, number=2, election=1, target=4))
        turn(v, live, stream, 12, 4, [[42, 2]], proof())
    v.close()
    after = rows(path)
    # Verify both cold heads and the selector after every successful durable write.
    if case in ("advance", "transient", "refresh", "handoff", "handoff_refresh", "split"):
        require(len(after) == len(prior) + (3 if case == "transient" else 1), "unexpected write count")
        recovered = Voter(image, path, False)
        position = 3 if case in ("handoff", "handoff_refresh") else 4
        recovered.status(*((0, 0, 2) if case == "split" else (position, 1, 1)))
        scratch = (c.c_uint64 * ((image.rx_clock_size() + 7) // 8))()
        require(image.rx_recover(recovered.obj, scratch), ("cold restore", case))
        recovered.close()
        require(rows(path) == after, "cold mutation")
    # A denied write or incomplete draft cannot change a single durable row.
    else:
        require(after == prior, ("unexpected mutation", case))
    return after


def main():
    """Exercise all fault paths under both native optimization levels."""
    cases = [
        ("advance", 0, 4, [[41, 2]]), ("handoff", 0, 1, [[19, 0], [20, 1]]),
        ("split", 0, 1, [[19, 0]]), ("insufficient", 0, 3, [[36, 2]]),
        ("journal", 1, 3, [[41, 0]]), ("short", 2, 3, []), ("entered", 3, -1, []),
        ("chain", 4, -1, []), ("authority", 5, -1, []), ("write", 6, -1, [[41, 2]]),
        ("split_write", 6, 3, [[19, 0]]), ("refresh", 7, -1, [[41, 2]]),
        ("handoff_refresh", 7, -1, [[19, 0]]), ("encode", 8, -1, [[41, 2]]),
        ("both", 9, 3, [[41, 0]]), ("transient", 10, 3, [[41, 0]]),
    ]
    reference = {}
    # Use distinct database directories and shared objects at each level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = build(out, level, window=True, instrument=instrument)
            ptr = c.c_void_p
            image.rx_support_open.argtypes = [ptr, ptr]
            image.rx_support_open.restype = c.c_bool
            image.rx_recover.argtypes = [ptr, ptr]
            image.rx_recover.restype = c.c_bool
            image.rx_turn.argtypes = [ptr, c.c_uint64, ptr]
            image.rx_turn.restype = c.c_int64
            with capture(out) as stream:
                # Match all durable bytes between optimization levels.
                for case, mode, status, expected in cases:
                    result = exercise(image, out / case, stream, case, mode, status, expected)
                    require(result == reference.setdefault(case, result), ("row mismatch", case))
                    # A failed refresh must leave exactly the same commit as the clean case.
                    if mode == 7:
                        clean = "handoff" if case == "handoff_refresh" else "advance"
                        require(result == reference[clean], ("refresh changed commit", case))
            print(level, "phase-three replay and publication checks passed")


# Importing this module must never open or write a fixture.
if __name__ == "__main__":
    main()
