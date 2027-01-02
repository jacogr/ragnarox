#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Inject publication failures only in a scratch image on private resumed fork stores."""

import argparse
import ctypes as c
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys
import tempfile

from faults import instrument
from generation_copy import unchanged
from incremental import BUILD, PathBuffer, require
from resume import Resumed, bind, build, reject, seed
from stream_writer import history, recover


@dataclass(frozen=True)
class Boundary:
    """Describe the syscall outcome independently of anything observed on disk."""

    name: str
    event: int
    mode: int
    calls: int
    published: bool
    pending: int = 0
    partial: int | None = None
    acknowledged: bool = False


CASES = (
    Boundary("clean", 0, 0, 9, True, acknowledged=True),
    Boundary("short-retry", 3, 2, 10, True, acknowledged=True),
    Boundary("no-progress", 1, 6, 1, False, partial=0),
    Boundary("header-full", 1, 1, 2, False, partial=1),
    Boundary("payload-full", 3, 1, 4, False, partial=215),
    Boundary("log-sync", 4, 3, 4, False),
    Boundary("tip-full", 6, 1, 7, False, pending=2),
    Boundary("tip-sync", 7, 3, 7, False, pending=213),
    Boundary("rename", 8, 4, 8, False, pending=213),
    Boundary("lost-rename", 8, 5, 8, True),
    Boundary("directory-sync", 9, 3, 9, True),
    Boundary("lost-receipt", 0, 0, 9, True),
)


def verify_disk(h, index, boundary):
    """Check all bytes including the precise unowned tail and temporary tip."""
    disk = h.directory / "db"
    before = int.from_bytes(h.tips[index][109:117], "little")
    after = int.from_bytes(h.tips[index + 1][109:117], "little")
    end = before + boundary.partial if boundary.partial is not None else after
    selected = index + int(boundary.published)
    require((disk / "log").read_bytes() == h.log[:end], ("extent", index, boundary.name))
    require((disk / "tip").read_bytes() == h.tips[selected], ("tip", index, boundary.name))
    members = {"lock", "log", "tip"}
    # A failed staging operation can leave private bytes but cannot select them.
    if boundary.pending:
        members.add("rxv.pending")
        require((disk / "rxv.pending").read_bytes() == h.tips[index + 1][:boundary.pending], "staging")
    require({p.name for p in disk.iterdir()} == members, ("namespace", boundary.name))


def reopen(library, folder, index, name):
    """Verify independently in a new process using an unmodified native image."""
    lib = bind(c.CDLL(library))
    case = history(Path(folder))
    boundary = next(b for b in CASES if b.name == name)
    count = index + int(boundary.published)
    with unchanged(case.old.directory):
        verify_disk(case.old, index, boundary)
        recover(lib, case, count)
        # With no tail, only the exact visible tip may admit a fresh writer.
        if boundary.published or boundary.partial == 0:
            reject(lib, case, index if boundary.published else index + 1)
            stream = Resumed(lib, case, count)
            require(stream.opened, "exact reopen")
            # Verify every visible map through indexed admission too.
            try:
                case.paths(lib, case.old, stream.reader(), reversed(range(count)))
            # The worker must release the exclusive gate after verification.
            finally:
                require(lib.rx_stream_close(stream.handle), "reopen close")
        # No writer owns an unpublished tail, even a complete matching one.
        else:
            reject(lib, case, index)
            reject(lib, case, index + 1)


def attempt(lib, clean, root, index, boundary):
    """Commit one resumed delta before the target checkpoint or sibling switch."""
    case = history(root)
    h = case.old
    seed(lib, case, index - 1)
    stream = Resumed(lib, case, index - 1)
    require(stream.opened, "baseline resume")
    # Keep an outstanding adapter across the uncertain publication.
    try:
        stream.position(index - 1)
        stream.put(index - 1)
        borrowed = stream.reader()
        stream.position(index)
        events = c.c_uint64()
        lib.rx_fault_arm(boundary.event, boundary.mode)
        stream.put(index, refuse=not boundary.acknowledged, stop=-1 if boundary.name == "lost-receipt" else 0)
        hit = lib.rx_fault_finish(c.byref(events))
        require((hit, events.value) == (boundary.mode, boundary.calls), ("missed fault", boundary.name, hit, events.value))
        verify_disk(h, index, boundary)
        # Clean and short-write control calls must remain usable immediately.
        if boundary.acknowledged:
            case.paths(lib, h, stream.reader(), reversed(range(index + 1)))
        # Require both the old adapter and the writer to fail without consuming staging.
        else:
            with unchanged(root):
                require(not lib.rx_stream_reader(stream.handle), "reader after failure")
                path = PathBuffer(lib, h.versions)
                require(not lib.rx_step(borrowed, path.path, h.versions[0].target, path.storage,
                                        h.versions[0].size, path.edits, path.capacity, False), "borrow after failure")
                stream.put(index, refuse=True)
    # A fenced handle must still release its real descriptors.
    finally:
        require(lib.rx_stream_close(stream.handle), "session release")
    with unchanged(root):
        subprocess.run([sys.executable, "-B", __file__, "--reopen", clean._name, root, str(index), boundary.name],
                       timeout=120, check=True, close_fds=True)


def main():
    """Compile the fault image and the separate clean recovery image in disposable storage."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--large", action="store_true")
    parser.add_argument("--reopen", nargs=4)
    args = parser.parse_args()
    # Workers have no path to the injection library or parent session.
    if args.reopen:
        image, root, index, name = args.reopen
        reopen(image, root, int(index), name)
        return
    level = "-O" + args.level
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        clean = build(folder, level, Path(__file__).with_name("resume.xlls"), args.large)
        image = instrument(folder, level, Path(__file__).with_suffix(".xlls"),
                           (BUILD / "storage/sqlite3.o",), rename_owner="pair.replace",
                           flags=("-Dstorage_runs",) if args.large else ())
        lib = bind(c.CDLL(str(image)))
        require(lib.rx_stream_limit() == (4096 if args.large else 1024), "fault profile")
        lib.rx_fault_arm.argtypes = [c.c_uint64, c.c_int]
        lib.rx_fault_arm.restype = None
        lib.rx_fault_finish.argtypes = [c.POINTER(c.c_uint64)]
        lib.rx_fault_finish.restype = c.c_int
        # The checkpoint starts a fresh path. The other target restores a competing sibling.
        for index in (10, 12):
            # A separate store prevents accidental repair or reuse between cases.
            for boundary in CASES:
                with tempfile.TemporaryDirectory(dir=folder) as root:
                    attempt(lib, clean, Path(root), index, boundary)
            print(level, index, len(CASES), "publication cases verified")


# Only the explicit offline driver starts workers.
if __name__ == "__main__":
    main()
