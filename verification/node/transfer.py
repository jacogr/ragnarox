# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Observe signed Tiny recovery through two independent native owners."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import struct
import subprocess

from boundary import digest, ed25519, expected, message, prefix, probe, require, rows, sequence
from listeners import layout

START, SEND, RECEIVE, FETCH, PAGE, IMPORT, ACCEPT, REJECT, FIN, LOST, INVALID, PRIOR, EXPIRED, HELD = range(1, 15)


def ballot(frames, election=1, phase=1, position=0):
    """Transport identity one moves to voting position zero in set one."""
    _, header, root, _ = frames[25]
    body = message(digest(frames[0][1]), election, 1, phase, position, header, root)
    return body + ed25519(1, body, first=1)[1]


def owner(binary, folder, pin, params):
    """Start one native process with no controller access to its network channels."""
    payload = struct.pack("<II", 2, len(pin)) + pin + struct.pack("<I", len(params)) + params
    with (folder / "trace").open("xb") as trace:
        subprocess.run([binary, folder / "node.sqlite"], cwd=folder, env={"PATH": ""},
                       input=payload, stdout=trace, timeout=25, check=True)


def trace(folder, tags, peer, damaged=False):
    """Check all event boundaries and both authenticated connection generations."""
    raw = (folder / "trace").read_bytes()
    events = []
    # The binary trace is local to the same host as the two owners.
    while raw:
        tag, token, evidence, standard, size = struct.unpack_from("=5Q", raw)
        raw = raw[40:]
        require(size <= len(raw), "short event")
        events.append((tag, token, evidence, standard, raw[:size]))
        raw = raw[size:]
    require([e[0] for e in events] == tags, (folder, [e[:4] for e in events]))
    require(events[0][4] == peer, "unexpected pinned peer")
    # The damaged page ends the receiver before the donor can observe a clean FIN.
    live = events[1:-1] if damaged else events[1:]
    require(all(live[0][2:4]) and len({e[2:4] for e in live}) == 1, "changed connection")
    return events


def verify(folder, case, pins, frames, packets):
    """Bind the missing child to the same token before and after the reverse fetch."""
    stalled = case == "occupied"
    rejected = case in ("zero", "same", "occupied", "old", "wrong", "bad")
    fetch = case in ("valid", "same", "occupied", "damage")
    success = case in ("valid", "same", "occupied", "duplicate")
    sent, received = [START], [START]
    # The donor holds the first query until the actual token expires.
    if stalled:
        sent.extend((SEND, HELD, LOST))
        received.extend((RECEIVE, FETCH, EXPIRED))
    # A rejected request must never schedule work or import a child.
    if rejected:
        sent.extend((SEND, LOST))
        received.extend((RECEIVE, PRIOR, REJECT))
    # A restarted receiver already has the child and needs no reverse stream.
    if success or fetch:
        sent.append(SEND)
        received.append(RECEIVE)
        # Match the entire checked response before requiring durable import.
        if fetch:
            sent.append(PAGE)
            received.extend((FETCH, PAGE, IMPORT if success else INVALID))
        sent.append(FIN if success else LOST)
        # A failed import must never reach normal vote admission.
        if success:
            received.append(ACCEPT)
    a = trace(folder / "1", sent, pins[2], case == "damage")
    b = trace(folder / "2", received, pins[1])
    require(a[0][1] == 5 and b[0][1] == (5 if case == "duplicate" else 4), "initial history")
    require([e[4] for e in a if e[0] == SEND] == packets == [e[4] for e in b if e[0] == RECEIVE],
            "changed evidence")
    tickets = [e[1] for e in a if e[0] == SEND]
    require(tickets == [e[1] for e in a if e[0] in (FIN, LOST)], "wrong response ticket")
    require(all(tickets) and len(set(tickets)) == len(packets), "reused ticket")
    token = 0
    # Tokens are unique within the receiver and retained only during redelivery.
    for tag, current, _, _, data in b[1:]:
        # A replacement must have been issued by the live evidence session.
        if tag == RECEIVE:
            require(current > token, "recycled token")
            token = current
        # The prior descriptor is inert, even if its expired token is still present.
        elif tag == PRIOR:
            require(current == (b[1][1] if stalled else 0), "prior token")
            require(data == (digest(frames[25][1]) if stalled else bytes(32)), "prior target")
        # PAGE is a different, standard-profile transport event.
        elif tag != PAGE:
            require(current == token, "cross-token decision")
    query = digest(frames[25][1]) + b"\1" + struct.pack("<I", 16)
    requests = [e[4] for e in a if e[0] in (HELD, PAGE)]
    require(requests == [e[4] for e in b if e[0] == FETCH] == [query] * (int(stalled) + int(fetch)),
            "reverse fetch mismatch")
    # Verify actual wire bytes received by the second process.
    if fetch:
        child = frames[25][0]
        # The altered preimage body leaves the complete sealed header unchanged.
        if case == "damage":
            child = child[:297] + b"\0\1" + bytes(10)
        page = child + b"".join(frames[s][0] for s in (24, 12, 11))
        require([e[4] for e in b if e[0] == PAGE] == [page], "wrong CE 128 reply")
        # Compare the native STF result to the independently checked posterior.
        if success:
            require(b[-2][4] == frames[25][2], "wrong imported root")
        # Rejection after delivery has no remaining borrowed request bytes.
        else:
            require(b[-1][4] == b"", "unexpected invalid page payload")
    # Redelivery must preserve the exact signed bytes.
    if success:
        require(b[-1][4] == packets[-1], "replaced ballot")
    return success


def selected(baseline, result, frames, good):
    """Allow only the selected child, its index, the round and one ballot."""
    child = digest(frames[25][1])
    round_key = b"L" + struct.pack("<QQ", 1, 1)
    vote = round_key + bytes(3)
    added = {b"B" + child, b"H" + child, b"I" + struct.pack("<Q", 4), round_key, vote}
    require(result.keys() - baseline.keys() == added and result[vote] == good, "unexpected new rows")
    require(all(result.get(k) == v for k, v in baseline.items() if k != b"M"), "changed prefix")
    # Only the count, revision, best hash and checksum change in the RXM1 catalog.
    catalog = bytearray(baseline[b"M"][:-32])
    count, revision = struct.unpack_from("<QQ", catalog, 52)
    require(count == 4 and catalog[108:172] == digest(frames[24][1]) * 2, "wrong initial heads")
    struct.pack_into("<QQ", catalog, 52, 5, revision + 3)
    catalog[108:140] = child
    require(result[b"M"] == catalog + digest(bytes(catalog)), "wrong selected or finalized head")


def exercise(binary, base, level):
    """Establish each owner's archive from genesis without retrofitting bindings."""
    base.mkdir()
    record, members, frames = sequence(base, level)
    pins = {i: members[i][32:64] for i in (1, 2)}
    configs = {i: b"RXN1" + bytes([i]) + record for i in pins}
    original = {i: base / f"{i}.sqlite" for i in pins}
    # Each public position gets a separately verified and finalized slot 24.
    for i in pins:
        prefix(binary, original[i], configs[i], frames)
    require(probe(binary, original[1], configs[1], frames[25][0]) == expected(frames, True), "donor")
    good = ballot(frames)
    zero = ballot(frames, phase=0)
    cases = dict(old=[ballot(frames, election=0, position=1)], wrong=[ballot(frames, position=1)],
                 bad=[good[:-1] + bytes([good[-1] ^ 1])], zero=[zero], damage=[good],
                 valid=[good], duplicate=[good], same=[zero, good], occupied=[good, zero, good])
    baseline = rows(original[2])
    # Each control starts from a fresh closed archive unless replaying the duplicate.
    for case, packets in cases.items():
        folder = base / case
        folder.mkdir()
        _, overlay = layout()
        mode = {"damage": 1, "occupied": 2}.get(case, 0)
        donor = overlay + bytes([mode]) + b"".join(packets)
        # Only the donor gets the schedule. The receiver gets no expected result.
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = []
            # No socket, database handle or process input is shared between owners.
            for index, params in ((2, overlay), (1, donor)):
                path = folder / str(index)
                path.mkdir()
                source = base / "valid/2/node.sqlite" if index == 2 and case == "duplicate" else original[index]
                shutil.copyfile(source, path / "node.sqlite")
                jobs.append(pool.submit(owner, binary, path, configs[index], params))
            # Inspect databases only after both writers have exited cleanly.
            for job in jobs:
                job.result()
        success = verify(folder, case, pins, frames, packets)
        require(rows(folder / "1/node.sqlite") == rows(original[1]), "changed donor")
        archive = folder / "2/node.sqlite"
        result = rows(archive)
        # Every failed transfer must preserve the entire original snapshot.
        if not success:
            require(result == baseline, "failed exchange changed storage")
        # Successful replay must be idempotent and retain only one signed vote.
        else:
            selected(baseline, result, frames, good)
            require(probe(binary, archive, configs[2]) == expected(frames, True), "reopen")
            require(rows(archive) == result == rows(base / "valid/2/node.sqlite"), "non-idempotent restart")
        print(level, case, len(result), "rows", flush=True)


def main():
    """Retain stopped archives and native traces for independent inspection."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    args = parser.parse_args()
    exercise(args.binary.resolve(), args.base.resolve(), "-O" + args.level)


# Keep imports free of socket and database activity.
if __name__ == "__main__":
    main()
