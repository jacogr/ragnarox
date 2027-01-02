#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise actual root-checked publications across carry boundaries on stopped stores."""

import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from incremental import BUILD, PROFILE, Version, digest, encode, require
from prefix import History
from resume import Resumed, bind, build, reject
from stream_writer import Stream, history, session


def native(lib):
    """Use the exact large profile in the parent and fresh workers."""
    ptr, size = c.c_void_p, c.c_uint64
    lib = bind(lib)
    require(lib.rx_stream_limit() == 4096, "wrong stream profile")
    lib.rx_live_query.argtypes = [ptr, ptr, ptr, size, ptr]
    lib.rx_live_query.restype = c.c_bool
    return lib


def fixture(root):
    """Extend the empty branch with exact checkpoints and finish on an earlier sibling."""
    case = history(root)
    versions = case.old.versions
    parents = [entry[97:129] for entry in case.old.entries]
    # The final carry restores a competing path instead of extending the last target.
    for i in range(len(versions), 4097):
        parent = 3 if i in (13, 4095) else i - 1
        prior = versions[parent]
        path = prior.path if len(prior.path) < 8 else ()
        wire = prior.target[:64] + bytes([i % 256])
        record = encode(wire, prior.target[32:64], len(path), [])
        target = digest(wire) + prior.target[32:64] + digest(wire) + bytes([len(path)])
        versions.append(Version(target, path + (i,), len(record), 0, 0))
        case.records.append(record)
        case.states.append({})
        parents.append(prior.target[:32])
    require(len({v.target[:32] for v in versions}) == len(versions), "fixture collision")
    case.old = History(root, versions, case.records, parents, PROFILE)
    case.n = 4096
    return case


def provision(lib, case, count):
    """Generate an independent stopped journal without thousands of artificial fsyncs."""
    with session(lib, case):
        pass
    h = case.old
    end = int.from_bytes(h.tips[count][109:117], "little")
    (h.directory / "db/log").write_bytes(h.log[:end])
    (h.directory / "db/tip").write_bytes(h.tips[count])


def queries(stream, count):
    """Read all actual values and an equal number of absent keys through the adapter."""
    out = (c.c_uint64 * 4)()
    buf = c.create_string_buffer(stream.case.capacity)
    keys = [v.target[:32] for v in stream.h.versions[:count]]
    known = set(keys)
    hits = misses = 0
    # Match complete bytes even for siblings with equal posterior roots.
    for i, key in enumerate(keys):
        require(stream.lib.rx_live_query(stream.handle, key, buf, len(buf), out), "failed read")
        require(out[2] == 1 and buf[:out[1]] == stream.case.records[i], "wrong value")
        hits += out[0]
        absent = digest(b"absent" + key)
        require(absent not in known, "miss collision")
        require(stream.lib.rx_live_query(stream.handle, absent, buf, len(buf), out), "failed miss")
        require(not out[1] and not out[2], "false hit")
        misses += out[0]
    require(out[3] == 3 * (count & -count) - 1, "wrong carry")
    require((hits, misses) == {4095: (236861, 281713), 4096: (45070, 49152)}[count], "search comparisons")
    print(count, "hits", hits, "misses", misses, "ordinal stores", out[3])
    return hits, misses


def worker(library, folder, stop):
    """Rebuild the exact original prefix or die during the full 4,096-position install."""
    lib = native(c.CDLL(library))
    case = fixture(Path(folder))
    count = 4095 if stop else 4096
    stream = Resumed(lib, case, count)
    require(stream.opened, "worker resume")
    # Keep the verified lock through the last read or interrupted append.
    try:
        # Only a crash worker is allowed to modify the stopped journal.
        if stop:
            stream.position(count)
            stream.put(count, stop=stop)
            raise RuntimeError("missed install cut")
        queries(stream, count)
        case.paths(lib, case.old, stream.reader(), reversed(range(count)))
        stream.reject(count)
    # Clean verification must release both descriptors.
    finally:
        require(lib.rx_stream_close(stream.handle), "worker close")


def child(lib, root, stop=0):
    """Prevent any original pointer, live index or inherited descriptor entering recovery."""
    result = subprocess.run([sys.executable, "-B", __file__, "--worker", lib._name, root, str(stop)],
                            timeout=120, close_fds=True)
    require(result.returncode == (77 if stop else 0), ("worker", stop, result.returncode))


def controls(lib, case):
    """Probe old byte stability, invalid handle copies and exact index capacity."""
    root = case.old.directory
    require(not Stream(lib, case, 4097).opened and not any(root.iterdir()), "oversize open")
    provision(lib, case, 4094)
    stream = Resumed(lib, case, 4094)
    require(stream.opened, "large admission")
    # Both the singleton and largest carry must preserve the initial prefix.
    try:
        original = stream.handle
        # A copied owner cannot publish, even with an otherwise valid path and tip.
        with unchanged(root):
            stream.position(4094)
            stream.handle = c.create_string_buffer(bytes(original))
            require(not lib.rx_stream_reader(stream.handle) and not lib.rx_stream_close(stream.handle),
                    "copied handle borrowed or released the original owner")
            key = case.old.entries[0][:32]
            buf = c.create_string_buffer(case.capacity)
            out = (c.c_uint64 * 4)()
            require(not lib.rx_live_query(stream.handle, key, buf, len(buf), out)
                    and not any(out) and not any(bytes(buf)), "copied query")
            stream.put(4094, refuse=True)
            stream.handle = original
            require(lib.rx_live_query(original, key, buf, len(buf), out) and out[0] and out[2]
                    and buf[:out[1]] == case.records[0], "original query after copy")
            stream.path.reset()
        # Verify the original chronological slots before and after each installation.
        for i in (4094, 4095):
            old = stream.locations[:64*i], stream.targets[:97*i]
            stream.position(i)
            stream.put(i)
            require(old == (stream.locations[:64*i], stream.targets[:97*i]), "moved metadata")
            queries(stream, i + 1)
        stream.reject(4096)
    # The real owner remains closable after a rejected copy and a full index.
    finally:
        require(lib.rx_stream_close(original), "close")
    with unchanged(root):
        child(lib, root)


def damaged(lib, case):
    """Fence on a damaged historical hit and preserve the original index on failure."""
    root = case.old.directory
    provision(lib, case, 4095)
    stream = Resumed(lib, case, 4095)
    require(stream.opened, "damage open")
    out = (c.c_uint64 * 4)()
    buf = c.create_string_buffer(case.capacity)
    # Alter one byte after admission on the sibling needed by the next put.
    try:
        stream.position(4095)
        offset = int.from_bytes(case.old.rows[3][-8:], "little")
        with (root / "db/log").open("r+b") as log:
            log.seek(offset)
            byte = log.read(1)[0]
            log.seek(offset)
            log.write(bytes([byte ^ 1]))
        with unchanged(root):
            key = case.old.entries[3][:32]
            require(not lib.rx_live_query(stream.handle, key, buf, len(buf), out), "damaged hit accepted")
            require(not lib.rx_stream_reader(stream.handle), "reader after damage")
            stream.put(4095, refuse=True)
    # Failure must still release the gate and the underlying descriptor.
    finally:
        require(lib.rx_stream_close(stream.handle), "damage close")
    reject(lib, case, 4095)


def cuts(lib, case):
    """Refuse stale evidence and verify all versions from scratch after each interrupted carry."""
    root = case.old.directory
    provision(lib, case, 4095)
    # A returned failure leaves a partly copied volatile index and a committed tip.
    stream = Resumed(lib, case, 4095)
    require(stream.opened, "partial install open")
    borrowed = stream.reader()
    stream.position(4095)
    stream.put(4095, stop=-11, refuse=True)
    require(not lib.rx_stream_reader(stream.handle), "exposed partial index")
    with unchanged(root):
        stream.put(4095, refuse=True)
    path = stream.path
    path.reset()
    v = case.old.versions[0]
    require(not lib.rx_step(borrowed, path.path, v.target, path.storage, v.size, path.edits, path.capacity, False),
            "borrow survived partial install")
    require(lib.rx_stream_close(stream.handle), "partial close")
    reject(lib, case, 4095)
    with unchanged(root):
        child(lib, root)


def main():
    """Run large-profile checks separately from ordinary test discovery."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    # Workers use a new address space with the same compiled probe.
    if args.worker:
        library, root, stop = args.worker
        worker(library, root, int(stop))
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = native(build(Path(tmp), "-O" + args.level, Path(__file__).with_name("resume.xlls"), True))
        print("handle", lib.rx_stream_size())
        # No worker or control inherits a previous store's on-disk state.
        for check in (controls, damaged, cuts):
            with tempfile.TemporaryDirectory(dir=tmp) as root:
                check(lib, fixture(Path(root)))
        # Stop just before installation, during copying and before clearing the fence.
        for stop in (10, 11, 12):
            with tempfile.TemporaryDirectory(dir=tmp) as root:
                case = fixture(Path(root))
                provision(lib, case, 4095)
                child(lib, root, stop)
                reject(lib, case, 4095)
                with unchanged(Path(root)):
                    child(lib, root)


# Only the explicit offline driver starts workers.
if __name__ == "__main__":
    main()
