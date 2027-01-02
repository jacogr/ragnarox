# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Freeze one private native owner-five capture after all writers have closed."""

from dataclasses import dataclass
from hashlib import sha256
import os
import stat
from types import MappingProxyType

from restart import TIP_SIZE, read_native_stopped, require

PHASES = ("stopped", "partial", "5")
DIAGNOSTICS = ("5.raw", "5.err", "shards.json", "receipts.json", "lifecycle.json",
               "bundle", "layout", "epoch", "report.json")
NAMES = tuple(f"{phase}/db/{member}" for phase in PHASES for member in ("lock", "log", "tip")) + DIAGNOSTICS
VERSION = b"ragnarox/owner-5/v1\n"
MANIFEST_SIZE = len(VERSION) + sum(len(name) + 1 + 8 + 32 for name in NAMES)


@dataclass(frozen=True)
class Capture:
    """Expose verified rows by phase and exact member bytes by fixed relative name."""

    archives: MappingProxyType
    members: MappingProxyType


def regular(path, limit):
    """Read one bounded, unaliased file from the private, stationary capture."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    # Check before allocating, including for unexpected special files.
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "capture member")
        require(info.st_size <= limit, "capture budget")
        data = bytearray()
        # A short read need not indicate EOF. Never consume a growing tail.
        while len(data) < info.st_size:
            part = os.read(fd, min(1 << 20, info.st_size - len(data)))
            require(part, "short capture member")
            data.extend(part)
        require(not os.read(fd, 1), "long capture member")
        return bytes(data)
    # A failed close invalidates the member too.
    finally:
        os.close(fd)


def read_capture(root, *, pins, manifest_digest, max_bytes):
    """Require external phase pins, an independent manifest digest and a total member budget."""
    require(type(max_bytes) is int and 0 <= max_bytes < 2**64, "capture budget")
    require(type(manifest_digest) is bytes and len(manifest_digest) == 32, "manifest pin")
    require(set(pins) == set(PHASES), "phase pins")
    require(stat.S_ISDIR(root.lstat().st_mode), "capture root")
    require(set(os.listdir(root)) == {*PHASES, *DIAGNOSTICS, "manifest"}, "capture inventory")
    manifest = regular(root / "manifest", MANIFEST_SIZE)
    require(len(manifest) == MANIFEST_SIZE and sha256(manifest).digest() == manifest_digest, "manifest pin")

    archives, members = {}, {}
    previous = b""
    identity, _ = pins["stopped"]
    # Each new session may leave the pinned history unchanged, but cannot rewrite its prefix.
    for phase in PHASES:
        store_id, head = pins[phase]
        require(store_id == identity, "phase identity")
        require(type(head) is bytes and len(head) == TIP_SIZE, "phase head")
        # Bound replay before allocating. The stopped reader enforces this exact log extent.
        extent = int.from_bytes(head[109:117], "little")
        require(extent + TIP_SIZE <= max_bytes, "capture budget")
        rows, raw, sizes = read_native_stopped(root / phase, store_id=store_id,
                                              trusted_tip=head, include_files=True)
        require(raw["db/log"].startswith(previous), "phase prefix")
        previous = raw["db/log"]
        max_bytes -= sum(sizes.values())
        archives[phase] = MappingProxyType(rows)
        members.update({f"{phase}/{name}": data for name, data in raw.items()})

    # Freeze all diagnostics, including the trace, before any subsequent semantic checks.
    for name in DIAGNOSTICS:
        members[name] = regular(root / name, max_bytes)
        max_bytes -= len(members[name])

    # Rebuild the only permitted encoding. Manifest text never supplies a filesystem path.
    expected = bytearray(VERSION)
    for name in NAMES:
        data = members[name]
        expected.extend(name.encode("ascii") + b"\0" + len(data).to_bytes(8, "little") + sha256(data).digest())
    require(manifest == expected, "capture manifest")
    return Capture(MappingProxyType(archives), MappingProxyType(members))
