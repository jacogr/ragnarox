# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Unsigned Tiny handoff with independent in-memory pins and no network operations."""

import ctypes as c
from dataclasses import dataclass, replace
from pathlib import Path
import tempfile

from credit import cost
from prefix import tip
from resident import ROOT, Owner, bind, build_library, digest, encode, le, require
from restart import TIP_SIZE, read_native_stopped


@dataclass(frozen=True)
class Scope:
    """Identify a specific checkpoint independently of the replaceable directory."""

    peer: int
    role: str
    profile: str
    phase: str


@dataclass(frozen=True)
class Checkpoint:
    """Hold only a parent-provisioned or independently confirmed pin."""

    scope: Scope
    identity: bytes
    head: bytes


@dataclass(frozen=True)
class Publication:
    """Bind one ordered physical batch to its exact predecessor and successor."""

    scope: Scope
    identity: bytes
    prior: bytes
    edits: tuple[tuple[bytes, bytes, bool], ...]
    successor: bytes


def provision(peer):
    """Derive deterministic fixture identities outside the candidate archive."""
    scope = Scope(peer, "validator", "Tiny", "initial")
    identity = digest(b"validator" + le(peer)) + digest(b"configured genesis") + digest(b"Tiny") + bytes(1)
    return Checkpoint(scope, identity, tip(identity, 0, 0, bytes(32), b""))


def clock(now):
    """Encode the sealed T row independently of the native writer."""
    raw = le(now)
    return raw + digest(raw)


def plan(parent):
    """Predict all nonempty batches before admission, including a clock-only change."""
    batches = (((b"M", b"fixed", False), (b"T", clock(17), False)), ((b"T", clock(18), True),))
    prior = parent.head
    records = []
    # The equal-time writer between these effects publishes no record.
    for number, edits in enumerate(batches, 1):
        payload = encode(edits)
        end = int.from_bytes(prior[109:117], "little") + TIP_SIZE + len(payload)
        successor = tip(parent.identity, number, end, prior[-32:], payload)
        records.append(Publication(parent.scope, parent.identity, prior, edits, successor))
        prior = successor
    return tuple(records)


def confirm(parent, receipts):
    """Match the entire sequence to the trusted plan before considering handoff."""
    expected = plan(parent)
    require(receipts == expected, "publication sequence")
    return Checkpoint(replace(parent.scope, phase="closed"), parent.identity, expected[-1].successor)


def inspect(path, parent, checkpoint):
    """Check exact members and all logical rows before admitting a cold reader."""
    expected = plan(parent)
    require(checkpoint == confirm(parent, expected), "checkpoint binding")
    log = b"".join(item.successor + encode(item.edits) for item in expected)
    members = {"db/lock": b"", "db/log": log, "db/tip": checkpoint.head}
    rows = {k: v for item in expected for k, v, _ in item.edits}
    actual = read_native_stopped(path, store_id=parent.identity, trusted_tip=checkpoint.head, include_files=True)
    require(actual == (rows, members, {k: len(v) for k, v in members.items()}), "physical handoff")
    return rows


def head(owner):
    """Copy the observed head without consulting the filesystem or expected value."""
    result = c.create_string_buffer(TIP_SIZE)
    require(owner.lib.rx_controller_head(owner.p, result), "no receipt")
    return result.raw


def run_writer(lib, path, parent, fault=None):
    """Withhold the entire handoff through checked close and independent replay."""
    path.mkdir(mode=0o700)
    first, second = plan(parent)
    limits = cost(first.edits, second.edits)
    owner = Owner(lib, path)
    owner.open(parent.head, identity=parent.identity, create=True, limits=limits)
    # Even assertion failure must retire the single-use lease.
    try:
        require(head(owner) == parent.head, "initial pin")
        require(owner.put(first.edits) == 2, "initial mutations")
        observed = replace(first, successor=head(owner))
        require(observed == first and lib.state(owner.p, first.successor, 2, 1, False), "first receipt")
        require(lib.rx_controller_time(owner.p, 17), "equal writer")
        require(lib.state(owner.p, first.successor, 2, 1, False), "equal time published")
        # Simulate a durable T update whose successful reply never reached the owner.
        if fault == "lost":
            require(lib.fault(owner.p, True), "install lost reply")
            require(not lib.rx_controller_time(owner.p, 18), "lost finish")
            require(lib.state(owner.p, first.successor, 3, 2, True), "lost fence")
            require(not lib.rx_controller_head(owner.p, c.create_string_buffer(TIP_SIZE)), "lost pin")
            require(not lib.begin(owner.p, False), "fenced read")
            return None
        require(lib.rx_controller_time(owner.p, 18), "time publication")
        receipts = (observed, replace(second, prior=observed.successor, successor=head(owner)))
        require(receipts == (first, second), "clock receipt")
        require(lib.state(owner.p, second.successor, 3, 2, False), "clock dispatch")
        # A later refusal cannot erase the T-only publication or authorize output.
        require(not lib.rx_controller_time(owner.p, 17), "regression")
        require(head(owner) == second.successor, "refusal changed pin")
        owner.verify({b"M": b"fixed", b"T": clock(18)})
    # The probe checks the actual close result and every stale callback.
    finally:
        owner.close(fault == "close")
    # In the close control the probe verified a real descriptor failure.
    if fault == "close":
        return None
    checkpoint = confirm(parent, receipts)
    inspect(path, parent, checkpoint)
    return checkpoint


def reject(reason, call, *args):
    """Only the expected refusal can satisfy a negative control."""
    # Check the precise cause before accepting the refusal.
    try:
        call(*args)
    # An unrelated reader failure cannot count as a rejected pin.
    except ValueError as exc:
        require(exc.args == (reason,), "wrong refusal")
        return
    raise ValueError("unexpected handoff")


def exercise(lib, root):
    """Keep candidate bytes identical across success, lost reply and failed close."""
    parent, other = provision(0), provision(1)
    path = root / "clean"
    checkpoint = run_writer(lib, path, parent)
    first, second = plan(parent)
    # A missing receipt, including the final one, never authorizes a shorter history.
    for bad in ((), (first,), (second,), (first, first, second), (second, first),
                (first, plan(other)[1]), (first, replace(second, prior=parent.head)),
                (replace(first, edits=first.edits[::-1]), second)):
        reject("publication sequence", confirm, parent, bad)
    swapped = run_writer(lib, root / "other", other)
    # The parent selects the peer and phase even when the visible rows coincide.
    for bad in (None, swapped, replace(checkpoint, head=first.successor),
                replace(checkpoint, identity=other.identity)):
        reject("checkpoint binding", inspect, path, parent, bad)
    # Bind each external index dimension independently of the head bytes.
    for change in (dict(peer=1), dict(role="observer"), dict(profile="Full"), dict(phase="partial")):
        bad = replace(checkpoint, scope=replace(checkpoint.scope, **change))
        reject("checkpoint binding", inspect, path, parent, bad)
    rows = inspect(path, parent, checkpoint)
    require(rows == inspect(root / "other", other, swapped), "matching logical state")
    reject("tip mismatch", inspect, root / "other", parent, checkpoint)
    reader = Owner(lib, path)
    replay, count, _ = cost(first.edits, second.edits)
    reader.open(checkpoint.head, identity=checkpoint.identity, inspect=True, limits=(replay, count, 0))
    # A fresh pinned inspection must expose no writer.
    try:
        require(not lib.begin(reader.p, True), "inspection writer")
        reader.verify(rows)
    # Retire the read-only lease before any further experiment.
    finally:
        reader.close()
    # Candidate bytes alone cannot repair missing controller evidence.
    for fault in ("lost", "close"):
        failed = root / fault
        require(run_writer(lib, failed, parent, fault) is None, "uncertain handoff")
        # Compare as raw evidence only. Never open a replacement owner on these bytes.
        for member in ("db/lock", "db/log", "db/tip"):
            require((failed / member).read_bytes() == (path / member).read_bytes(), "fault evidence")


def main():
    """Build only the native offline probe in disposable local storage."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        root = Path(directory)
        lib = bind(build_library(root, Path(__file__).with_suffix(".xlls"), []))
        lib.rx_controller_time.argtypes = [c.c_void_p, c.c_uint64]
        lib.rx_controller_head.argtypes = [c.c_void_p, c.c_void_p]
        lib.rx_controller_time.restype = lib.rx_controller_head.restype = c.c_bool
        exercise(lib, root)
    print("unsigned Tiny controller receipts and checked handoff passed")


# Importing the fixture must not open an archive.
if __name__ == "__main__":
    main()
