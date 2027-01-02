#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Interrupt a private admitted session and retry only independently retained intents."""

import argparse
from contextlib import contextmanager
import ctypes as c
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from time import monotonic

from generation_copy import inventory, unchanged
from incremental import BUILD, require
from owner_batch import packet_for, provision
from owner_session import call, compare, expired, fixed, native
from payload import verify
from prefix_pair import directory, locked
from resume import build
from stream_writer import history


CLOSE, SYNC, FULL, WRITE, RENAME, PUT = range(1, 7)


def bind(image):
    """Only disposable images expose these controls."""
    lib = native(c.CDLL(str(image)))
    lib.trial_arm.argtypes = [c.c_int] * 3
    lib.trial_arm.restype = None
    lib.trial_end.argtypes = [c.POINTER(c.c_int)]
    lib.trial_end.restype = c.c_int
    return lib


def instrument(folder, level):
    """Redirect only expanded call sites. Preserve every shim's real syscall."""
    ir = folder / "faults.ll"
    source = Path(__file__).with_suffix(".xlls").resolve()
    subprocess.run([BUILD / "xllc", "expand", source, "-o", ir], cwd=verify.ROOT, check=True)
    text = ir.read_text()
    before, marker, after = text.partition("define i32 @trial_close(")
    require(marker and "call i32 @close(" in after, "close wrapper")
    # Include linked storage modules that follow the test-only definitions.
    wrapper, end, rest = after.partition("\n}")
    require(end and wrapper.count("call i32 @close(") == 1, "close redirect")
    text = (before.replace("call i32 @close(", "call i32 @trial_close(") + marker + wrapper + end
            + rest.replace("call i32 @close(", "call i32 @trial_close("))

    def patch(owner, old, new):
        """Refuse unexpected changes to the single selected function."""
        nonlocal text
        definitions = [line for line in text.splitlines() if line.startswith("define ") and f"@{owner}(" in line]
        require(len(definitions) == 1, owner)
        start = text.index(definitions[0])
        stop = text.index("\n}", start)
        body = text[start:stop]
        require(body.count(old) == 1, (owner, old))
        text = text[:start] + body.replace(old, new) + text[stop:]

    patch("file.write", "@write(", "@trial_write(")
    patch("file.sync", "@fsync(", "@trial_sync(")
    # Darwin requests an extra device cache flush after each fsync.
    if sys.platform == "darwin":
        patch("file.sync", "call i32 (i32, i32, ...) @fcntl(", "call i32 @trial_full(")
    patch("check.install", "@renameat(", "@trial_rename(")
    patch("packet.warm", "@batch.put(", "@trial_put(")
    install, = [line for line in text.splitlines() if "call void @runs.install(" in line and "i64 %at," in line]
    require(install.endswith("i32 0)"), "install stop")
    patch("batch.put", install, install.replace("@runs.install(", "@trial_install(").replace("i32 0)", "i32 %stop)"))
    patch("batch.put", "@check.point(i32 %stop, i32 9)", "@trial_installed(i32 %stop, i32 9)")
    ir.write_text(text)
    image = folder / "faults.so"
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    subprocess.run([clang, mode, "-fPIC", level, ir, BUILD / "storage/sqlite3.o", "-o", image], check=True)
    return bind(image)


@dataclass(frozen=True)
class Evidence:
    """The oracle fixes the visible count, extra log bytes and staged tip length."""

    count: int
    tail: int = 0
    pending: int = 0

    def check(self, root, h, stable):
        """Check the complete prefix and every possible partial write."""
        disk = root / "db"
        end = int.from_bytes(h.tips[self.count][109:117], "little")
        require((disk / "log").read_bytes() == h.log[:end + self.tail], ("log", self))
        require((disk / "tip").read_bytes() == h.tips[self.count], ("tip", self))
        members = fixed(root)
        # Compare a pending file explicitly and exclude only its own inventory entry.
        if self.pending:
            pending = members.pop("db/pending")
            require(stat.S_ISREG(pending[2]) and pending[3] == 1, "pending type or aliases")
            require((disk / "pending").read_bytes() == h.tips[self.count + 1][:self.pending], "pending")
            # APFS counts the extra directory entry. Other filesystems can
            # leave the directory link count unchanged for a regular file.
            prior = stable["db"]
            require(members["db"][3] in (prior[3], prior[3] + 1), "pending link count")
            members["db"] = members["db"][:3] + (prior[3], members["db"][4])
        require(members == stable, ("owner, catalog or unexpected member", self))


def symlink_control(folder):
    """Refuse an external target even when it contains the exact expected tip."""
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp) / "store"
        disk = root / "db"
        disk.mkdir(parents=True)
        h = history(root).old
        end = int.from_bytes(h.tips[6][109:117], "little")
        (disk / "log").write_bytes(h.log[:end])
        (disk / "tip").write_bytes(h.tips[6])
        stable = fixed(root)
        target = Path(tmp) / "outside"
        target.write_bytes(h.tips[7])
        (disk / "pending").symlink_to(target)
        # Reject the directory entry before reading through the symlink.
        try:
            Evidence(6, pending=213).check(root, h, stable)
        # An unrelated refusal would leave the type check untested.
        except ValueError as exc:
            require(str(exc) == "pending type or aliases", "wrong symlink refusal")
        # Following the target would accept its exact bytes.
        else:
            raise ValueError("accepted symlinked pending tip")


def row_size(case, i):
    """Include the exact header and single-insert framing."""
    return 262 + len(case.records[i])


def publication(case, i, point):
    """Map a native publication boundary to independent journal evidence."""
    # Rename is the first point selecting this complete transaction.
    if point >= 6:
        return Evidence(i + 1)
    tail = 213 if point == 1 else row_size(case, i)
    return Evidence(i, tail, {4: 1, 5: 213}.get(point, 0))


def syscall(case, stage, family, index):
    """Classify a failed syscall by ordinal without using the observed files."""
    # Lost replies have no remaining writes, even when a repeated barrier fails.
    if stage == "lost":
        return Evidence(12)
    initial = (8 if family == CLOSE else 5) if stage == "cold" else 3
    # Admission and pre-continuation calls precede all six transactions.
    if index <= initial:
        return Evidence(6)
    row, slot = divmod(index - initial - 1, 3)
    # All final barriers and checked releases follow the last append.
    if row >= 6:
        return Evidence(12)
    i = 6 + row
    # A close can lose the old-tip read, staged tip or new-tip read.
    if family == CLOSE:
        return (Evidence(i), publication(case, i, 5), Evidence(i + 1))[slot]
    # Sync the log, complete pending tip and then the renamed directory.
    return (publication(case, i, 2), publication(case, i, 5), Evidence(i + 1))[slot]


def recover(clean, root, case, evidence, intent, *, sibling=False):
    """Retry the exact retained packet in fresh storage, then validate every fork."""
    with directory(root) as parent:
        handle = c.create_string_buffer(clean.rx_session_size())
        # Tails and pending files strand the fixture, including fully matching tails.
        if evidence.tail or evidence.pending:
            with unchanged(root):
                call(clean, handle, intent, parent, reject=True)
                expired(clean, handle, intent, parent)
                with locked(clean, root):
                    pass
            return
        work = call(clean, handle, intent, parent)
        end = 13 if sibling else 12
        require(work[8] == end - evidence.count, ("replayed acknowledged row", evidence))
        ack = intent[640:1276]
        # Advance the independent floor before dispatching the signed sibling.
        if not sibling:
            following = packet_for(case, 3, 12, 13)
            require(following[4:640] == ack, "sibling prior")
            require(call(clean, handle, following)[8] == 1, "missing sibling")
            ack = following[640:1276]
        require(clean.rx_session_finish(handle), "fresh finish")
    snapshot = history(root)
    require((root / "db/log").read_bytes() == snapshot.old.log, "recovery log")
    compare(clean, snapshot, 13, ack)


def attempt(lib, clean, seed, case, stage, family, index, action, evidence, *, success=False):
    """Run one returned outcome and check cleanup separately from process death."""
    with tempfile.TemporaryDirectory(dir=seed.parent) as tmp:
        root = Path(tmp)
        shutil.copytree(seed, root, dirs_exist_ok=True)
        handle = c.create_string_buffer(lib.rx_session_size())
        packet = packet_for(case, 3, 6, 12)
        sibling = stage == "sibling"
        with directory(root) as parent:
            # Warm calls follow a real successful open on a non-genesis prefix.
            if stage in ("warm", "sibling"):
                call(lib, handle, packet_for(case, 3, 5, 6), parent)
                # The final packet restores the other fork after the checkpoint.
                if sibling:
                    call(lib, handle, packet)
                    packet = packet_for(case, 3, 12, 13)
            stable = fixed(root)
            before = inventory(root)
            lib.trial_arm(family, index, action)
            work = call(lib, handle, packet, parent if stage in ("cold", "lost") else None, reject=not success)
            calls = c.c_int()
            hits = lib.trial_end(c.byref(calls))
            require(hits == int(index != 0) and calls.value >= index, ("missed fault", stage, family, index))
            # Successful short-write retries and clean controls must actually finish.
            if success:
                require(work[8] == (0 if stage == "lost" else 6), "wrong clean writes")
                require(lib.rx_session_finish(handle), "clean close")
            expired(lib, handle, packet, parent)
            evidence.check(root, case.old, stable)
            # Every refused operation before mutation preserves the original inventory.
            if not evidence.tail and (stage == "lost" or evidence.count == 6):
                require(inventory(root) == before, "pre-publication change")
            with locked(clean, root):
                pass
        # A failed submit never permits another warm operation on its old handle.
        if not success:
            recover(clean, root, case, evidence, packet, sibling=sibling)
        return calls.value


def sweeps(lib, clean, seeds, case):
    """Assert clean call counts before losing every close and barrier in order."""
    families = [CLOSE, SYNC] + ([FULL] if sys.platform == "darwin" else [])
    # Cold open includes admission. Lost reply repeats barriers without a put.
    for stage, counts in (("cold", (33, 26)), ("lost", (15, 8)), ("warm", (28, 24))):
        seed = seeds[stage]
        # Enumerate the two distinct device barriers separately where available.
        for family in families:
            total = attempt(lib, clean, seed, case, stage, family, 0, 0, Evidence(12), success=True)
            require(total == counts[int(family != CLOSE)], ("baseline", stage, family, total))
            # Each selected call must withhold the reply even after publication.
            for index in range(1, total + 1):
                evidence = syscall(case, stage, family, index)
                attempt(lib, clean, seed, case, stage, family, index, 1, evidence)
            print(stage, {CLOSE: "close", SYNC: "fsync", FULL: "F_FULLFSYNC"}[family], total, flush=True)


def writes(lib, clean, seed, case):
    """Challenge the warm checkpoint and the checkpoint rename result."""
    # Four writes and one rename per entry, plus one warm put per entry.
    for family, count in ((WRITE, 24), (RENAME, 6), (PUT, 6)):
        require(attempt(lib, clean, seed, case, "warm", family, 0, 0, Evidence(12), success=True) == count,
                "warm baseline")
    require(attempt(lib, clean, seed, case, "warm", WRITE, 1, 1, Evidence(6)) == 1, "zero progress")
    # Index ten is the checkpoint. Split header, payload and tip remainder.
    for ordinal, fragment in ((17, Evidence(10, 1)), (18, Evidence(10, 214)),
                              (20, Evidence(10, row_size(case, 10), 2))):
        require(attempt(lib, clean, seed, case, "warm", WRITE, ordinal, 2, Evidence(12), success=True) == 25,
                "short retry")
        # Either EIO or zero on the remainder must preserve only the written fragment.
        for mode in (3, 4):
            require(attempt(lib, clean, seed, case, "warm", WRITE, ordinal, mode, fragment) == ordinal + 1,
                    "short failure")
    # The same failed API result can leave two different visible tips.
    for mode, point in ((1, 5), (2, 6)):
        require(attempt(lib, clean, seed, case, "warm", RENAME, 5, mode, publication(case, 10, point)) == 5,
                "rename count")


def worker(image, directory_name, ordinal, point):
    """Start with no inherited owner. Only the parent supplies authorized packets."""
    lib = bind(image)
    handle = c.create_string_buffer(lib.rx_session_size())
    with directory(Path(directory_name)) as parent:
        first = bytes.fromhex(sys.stdin.buffer.readline().decode())
        call(lib, handle, first, parent)
        os.write(1, first[640:1276])
        packet = bytes.fromhex(sys.stdin.buffer.readline().decode())
        # Positive points interrupt the actual warm packet with the gate held.
        if point > 0:
            lib.trial_arm(PUT, ordinal, point)
        call(lib, handle, packet)
        require(point <= 0, "missed exit")
        # A completed native call can lose its reply before delivery.
        if point == 0:
            os._exit(77)
        os.write(1, packet[640:1276])
        # Wait until the parent has recorded its independent handoff state.
        require(sys.stdin.buffer.readline() == b"exit\n", "unexpected dispatch")
        os._exit(77)


@contextmanager
def channel(cmd):
    """Keep the deadline and worker cleanup independent of buffered Python pipes."""
    peer, remote = socket.socketpair()
    with peer, remote:
        peer.settimeout(60)
        child = subprocess.Popen(cmd, stdin=remote, stdout=remote, close_fds=True)
        # The worker may stop midway through a command or reply.
        try:
            remote.close()
            yield child, peer
        # Never wait indefinitely for a failed protocol or kill another worker.
        finally:
            # A completed worker has already released its gate.
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)


def receive(peer, timeout=60):
    """A fragmented response has one total deadline, even with partial progress."""
    deadline = monotonic() + timeout
    data = bytearray()
    # Receive exactly one RXU1 without consuming the next reply.
    while len(data) < 636:
        remaining = deadline - monotonic()
        # Never turn an expired deadline into an unbounded wait.
        if remaining <= 0:
            raise TimeoutError("receipt deadline")
        peer.settimeout(remaining)
        part = peer.recv(636 - len(data))
        # EOF cannot stand for a partial receipt.
        if not part:
            raise EOFError("short receipt")
        data.extend(part)
    peer.settimeout(60)
    return bytes(data)


def stalled():
    """An incomplete reply followed by EOF or a stalled peer must free the worker."""
    # Exercise abrupt EOF and a worker waiting for the next command.
    for tail, error in (("", EOFError), ("os.read(0, 1)", TimeoutError)):
        cmd = [sys.executable, "-B", "-c", "import os; os.write(1, b'!x'); " + tail]
        with channel(cmd) as (child, peer):
            require(peer.recv(1) == b"!", "control startup")
            # A startup timeout is never a successful stalled-reply test.
            try:
                receive(peer, 0.25 if error is TimeoutError else 60)
            # Only the selected partial reply outcome can end this control.
            except error:
                pass
            # A truncated frame must never be treated as a full receipt.
            else:
                raise ValueError("incomplete reply accepted")
        require(child.poll() is not None, "control worker still running")


def death(lib, clean, seed, case, ordinal, point):
    """Model the external floor outside both the worker and its store."""
    with tempfile.TemporaryDirectory(dir=seed.parent) as tmp:
        folder = Path(tmp)
        root = folder / "store"
        witness = folder / "witness"
        shutil.copytree(seed, root)
        stable = fixed(root)
        first = packet_for(case, 3, 5, 6)
        packet = packet_for(case, 3, 6, 12)
        sibling = packet_for(case, 3, 12, 13)
        witness.write_bytes(first[4:640] + first)
        cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root, str(ordinal), str(point)]
        with channel(cmd) as (child, peer):
            peer.sendall(first.hex().encode() + b"\n")
            ack = receive(peer)
            require(ack == first[640:1276] == packet[4:640], "first handoff")
            witness.write_bytes(ack + packet)
            peer.sendall(packet.hex().encode() + b"\n")
            # Negative points deliver the receipt but vary the external advancement.
            if point < 0:
                reply = receive(peer)
                require(reply == packet[640:1276] == sibling[4:640], "second handoff")
                # A recorded floor alone authorizes no dispatch.
                if point <= -2:
                    witness.write_bytes(reply)
                    require(witness.read_bytes() == sibling[4:640], "no-intent gap")
                # The next intent can also have been authorized before death.
                if point == -3:
                    witness.write_bytes(reply + sibling)
                peer.sendall(b"exit\n")
            require(child.wait(timeout=60) == 77 and not peer.recv(1), "unexpected worker reply")
        # No worker descriptor survives. Reacquire even on an unusable tail.
        with locked(clean, root):
            pass
        expected = ack + packet
        # The external record, never the observed journal, selects the next request.
        if point <= -2:
            expected = sibling[4:640] + (sibling if point == -3 else b"")
        require(witness.read_bytes() == expected, "external state")
        evidence = publication(case, 5 + ordinal, point) if point > 0 else Evidence(12)
        evidence.check(root, case.old, stable)
        # During the gap no worker receives an intent. Only a separate authorization
        # permits the following packet, even though its predecessor is visible.
        if point == -2:
            with unchanged(root):
                require(len(witness.read_bytes()) == 636, "outstanding intent")
                witness.write_bytes(expected + sibling)
        retained = witness.read_bytes()
        intent = retained[636:]
        require(intent[4:640] == retained[:636], "retry floor")
        recover(clean, root, case, evidence, intent, sibling=point <= -2)


def cuts(lib, clean, seed, case):
    """Distinguish returned errors from process death at each warm boundary."""
    # The first delta, checkpoint and final delta reach each publication point.
    for index in (6, 10, 11):
        ordinal = index - 5
        # Header, payload, log sync, staging, rename, barriers, readback and install.
        for point in range(1, 10):
            count = attempt(lib, clean, seed, case, "warm", PUT, ordinal, -point, publication(case, index, point))
            require(count == ordinal, "warm cut ordinal")
            death(lib, clean, seed, case, ordinal, point)
    # Index seven carries all eight positions. The disposable caller must fail
    # after exactly one store with the old count and head still fenced.
    require(attempt(lib, clean, seed, case, "warm", PUT, 2, -11, Evidence(8)) == 2, "partial carry")
    death(lib, clean, seed, case, 2, 11)
    # Challenge the next packet on the other branch at the same durable boundary.
    require(attempt(lib, clean, seed, case, "sibling", PUT, 1, -8, Evidence(13)) == 1, "sibling readback")
    # Lose the reply, lose external advancement, or stop before and after the next authorization.
    for point in (0, -1, -2, -3):
        death(lib, clean, seed, case, 0, point)


def main():
    """Run only as an explicit untimed verification job."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--worker", nargs=4)
    args = parser.parse_args()
    # Workers have no fixture oracle or authority to reconstruct an intent.
    if args.worker:
        image, root, ordinal, point = args.worker
        worker(image, root, int(ordinal), int(point))
        raise RuntimeError("missed worker interruption")
    stalled()
    level = "-O" + args.level
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        symlink_control(folder)
        clean = native(build(folder, level, Path(__file__).with_name("owner_session.xlls")))
        lib = instrument(folder, level)
        seeds = {stage: folder / stage for stage in ("cold", "lost", "warm")}
        # Each seed uses the same independent base owner and a different exact tip.
        for stage, count in (("warm", 5), ("cold", 6), ("lost", 12)):
            seeds[stage].mkdir()
            case = history(seeds[stage])
            provision(clean, case, 3, count)
        sweeps(lib, clean, seeds, case)
        writes(lib, clean, seeds["warm"], case)
        cuts(lib, clean, seeds["warm"], case)
        print("verified session interruptions", level, flush=True)


# The worker protocol exists only for this offline test.
if __name__ == "__main__":
    main()
