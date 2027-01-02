#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check scoped advisory reader drain on a private local fixture."""

import argparse
from contextlib import contextmanager
import ctypes as c
import fcntl
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile

from incremental import BUILD, PROFILE, bind_path, require
from incremental_faults import fixture
from matched import bind_library
from payload import verify
from prefix import History, flip
from prefix_pair import bind, directory, expected, locked
from writer_restart import provision

Witness = c.CFUNCTYPE(c.c_int, c.c_int, c.c_int, c.c_int)


def native(lib):
    """Match the opaque native handle and its descriptor witness."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_guard_size.restype = size
    lib.rx_guard.argtypes = [ptr, c.c_int, c.c_int, ptr, ptr, ptr, size, c.c_bool, Witness]
    lib.rx_guard.restype = c.c_bool
    lib.rx_guard_view.argtypes = [ptr, c.POINTER(ptr)]
    lib.rx_guard_view.restype = size
    lib.rx_guard_fd.argtypes = [ptr]
    lib.rx_guard_fd.restype = c.c_int
    lib.rx_guard_end.argtypes = lib.rx_guard_close.argtypes = [ptr]
    lib.rx_guard_end.restype = lib.rx_guard_close.restype = c.c_bool
    return bind(lib)


def identity(fd):
    """Compare open regular files, never descriptor numbers or path spelling."""
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "uncertain file identity")
    return [info.st_dev, info.st_ino]


def acquire(lib, root, data, drain=False, refuse=False, pause=False, owner_path=None):
    """Keep the original file identities independent of each fresh admission."""
    guard = c.create_string_buffer(lib.rx_guard_size())
    store, ack, history = (bytes.fromhex(data[k]) for k in ("store", "ack", "history"))
    require(len(store) == 97 and len(ack) == 282, "owner ABI")

    @Witness
    def witness(gate, log, pin):
        """Refuse any uncertainty while the actual locks are still held."""
        # ctypes callbacks must never propagate an exception into the guard.
        try:
            valid = (data["closed_group"] is True and data["gate"] != data["log"]
                     and identity(gate) == data["gate"] and identity(log) == identity(pin) == data["log"])
            # A pipe barrier exposes the handoff before the admission lock closes.
            if pause:
                print("handoff", flush=True)
                command = input()
                # Model death with both the gate and the new log descriptor held.
                if command == "exit":
                    os._exit(77)
                valid = valid and command == "continue"
            return int(valid)
        # A missing descriptor or interrupted witness confers no authority.
        except BaseException:
            return 0

    with directory(root) as parent, directory(owner_path or root / "owner") as owner:
        ok = lib.rx_guard(guard, parent, owner, store, ack, history, len(history), drain, witness)
    require(ok == (not refuse), ("guard result", drain, refuse))
    # A rejected handle must not lend or close a descriptor.
    if refuse:
        require(lib.rx_guard_fd(guard) == -1 and not lib.rx_guard_close(guard), "failed guard remained live")
    return guard


def close(lib, guard):
    """No proof survives close or can be released twice."""
    require(lib.rx_guard_close(guard), "guard close")
    require(lib.rx_guard_fd(guard) == -1 and not lib.rx_guard_close(guard), "stale handle")


def view(lib, guard, data):
    """Keep the actual borrowed value valid across rejected reader close."""
    address = c.c_void_p()
    size = lib.rx_guard_view(guard, c.byref(address))
    require(size and not lib.rx_guard_close(guard), "released live transaction")
    require(not lib.rx_guard_view(guard, c.byref(address)), "second active view")
    require(c.string_at(address, size) == bytes.fromhex(data["first"]), "view bytes")


def worker(library, root, mode):
    """Open in a fresh process and expose deterministic transaction boundaries."""
    lib = native(c.CDLL(library))
    data = json.loads(input())
    guard = acquire(lib, Path(root), data, mode == "drain", pause=mode == "handoff")
    # Keep a borrowed record live after admission and until the parent signals.
    if mode != "drain":
        view(lib, guard, data)
    print("ready", flush=True)
    command = input()
    # Model process death without cleanup or explicit unlock.
    if command == "exit":
        os._exit(77)
    require(command == "close", "unknown worker command")
    # End the read only after the parent has attempted drain.
    if mode != "drain":
        require(lib.rx_guard_end(guard), "view end")
    close(lib, guard)


def signal(job, message):
    """Send one pipe-framed command."""
    print(message, file=job.stdin, flush=True)


def expect(job, message):
    """Bound a failed rendezvous without inferring lock state from elapsed time."""
    require(select.select([job.stdout], [], [], 20)[0], "worker timeout")
    require(job.stdout.readline().strip() == message, "worker barrier")


@contextmanager
def process(lib, root, data, mode):
    """Start an independent reader or drainer with no inherited journal handles."""
    cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root, mode]
    with subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as job:
        # Keep each worker bounded even after a failed assertion in the parent.
        try:
            signal(job, json.dumps(data))
            expect(job, "handoff" if mode == "handoff" else "ready")
            yield job
        # Reap only this fixture's process on exceptional paths.
        finally:
            # A completed worker has already released its descriptors.
            if job.poll() is None:
                job.kill()
                job.wait()


def finish(job, crash=False):
    """Distinguish intentional worker death from a verification exception."""
    signal(job, "exit" if crash else "close")
    require(job.wait(timeout=20) == (77 if crash else 0), "worker status")


def races(lib, root, data):
    """Check both orders of the acquisition race and lost volatile proofs."""
    with process(lib, root, data, "handoff") as failed:
        acquire(lib, root, data, drain=True, refuse=True)
        finish(failed, crash=True)
    close(lib, acquire(lib, root, data, drain=True))
    with process(lib, root, data, "handoff") as first:
        acquire(lib, root, data, drain=True, refuse=True)
        signal(first, "continue")
        expect(first, "ready")
        # A reader survives admission release even while another reader starts.
        with locked(lib, root):
            acquire(lib, root, data, refuse=True)
        with process(lib, root, data, "reader") as second:
            acquire(lib, root, data, drain=True, refuse=True)
            finish(first)
            acquire(lib, root, data, drain=True, refuse=True)
            finish(second, crash=True)
    # Either close or process exit ends the proof and permits fresh admission.
    for crash in (False, True):
        with process(lib, root, data, "drain") as drainer:
            acquire(lib, root, data, refuse=True)
            acquire(lib, root, data, drain=True, refuse=True)
            # Check both locks directly, independent of the admission helper.
            for member in ("lock", "log"):
                with (root / "db" / member).open("rb") as probe:
                    conflict(probe, fcntl.LOCK_SH)
            finish(drainer, crash)
        reader = acquire(lib, root, data)
        acquire(lib, root, data, drain=True, refuse=True)
        close(lib, reader)
        close(lib, acquire(lib, root, data, drain=True))


def inherited(lib, root, data):
    """A forked reference holds the reader lock after the original pin closes."""
    guard = acquire(lib, root, data)
    read, write = os.pipe()
    pid = os.fork()
    # Use only descriptor operations and abrupt exit in the child.
    if pid == 0:
        os.close(write)
        os.read(read, 1)
        os._exit(0)
    os.close(read)
    # Only the child retains the shared open description after parent close.
    try:
        close(lib, guard)
        acquire(lib, root, data, drain=True, refuse=True)
    # Closing the pipe releases the child even if the assertion fails.
    finally:
        os.close(write)
        require(os.waitpid(pid, 0) == (pid, 0), "forked reader")
    close(lib, acquire(lib, root, data, drain=True))


def conflict(file, mode):
    """Distinguish a real lock conflict from any other I/O error."""
    # The observed lock must exclude the requested independent open.
    try:
        fcntl.flock(file, mode | fcntl.LOCK_NB)
    # Only actual contention demonstrates the hold.
    except BlockingIOError:
        return
    raise RuntimeError("independent descriptor ignored lock")


def descriptors(lib, root, data):
    """Exercise independent opens and final-close semantics in a single process."""
    first = acquire(lib, root, data)
    second = acquire(lib, root, data)
    view(lib, first, data)
    with (root / "db/log").open("rb+") as probe:
        conflict(probe, fcntl.LOCK_EX)
    acquire(lib, root, data, drain=True, refuse=True)
    require(lib.rx_guard_end(first), "transaction end")
    close(lib, first)
    acquire(lib, root, data, drain=True, refuse=True)
    duplicate = os.dup(lib.rx_guard_fd(second))
    close(lib, second)
    # Closing one duplicate cannot release a still-referenced reader lock.
    try:
        acquire(lib, root, data, drain=True, refuse=True)
    # Final close releases the shared open description.
    finally:
        os.close(duplicate)
    close(lib, acquire(lib, root, data, drain=True))
    # Explicit unlock through a duplicate invalidates the original lock too.
    with tempfile.NamedTemporaryFile(dir=root) as scratch, open(scratch.name, "rb+") as other:
        fd = os.dup(scratch.fileno())
        # Exercise the platform operation only on a separate disposable inode.
        try:
            fcntl.flock(scratch, fcntl.LOCK_SH | fcntl.LOCK_NB)
            conflict(other, fcntl.LOCK_EX)
            fcntl.flock(fd, fcntl.LOCK_UN)
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # The original file stays open after closing its duplicate.
        finally:
            os.close(fd)


def refusals(lib, root, data, h):
    """Refuse uncertain participation, changed identities and unacknowledged owners."""
    bad = [dict(closed_group=False), dict(gate=[-1, -1]), dict(log=[-1, -1]),
           dict(gate=data["log"]), dict(ack=expected(h, 4, 1)[1].hex()),
           dict(ack=flip(bytes.fromhex(data["ack"]), -1).hex()),
           dict(store=flip(h.identity, 0).hex()), dict(history=data["history"][:-2])]
    # An admission failure and a failed drain must each release both locks.
    for change in bad:
        # Check both lock modes with the same uncertain inputs.
        for drain in (False, True):
            acquire(lib, root, {**data, **change}, drain, refuse=True)
        close(lib, acquire(lib, root, data, drain=True))
    # A missing receipt is uncertainty even with intact catalogs and exact tip.
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        acquire(lib, root, data, drain=True, refuse=True, owner_path=Path(tmp))
        # Neither an older generation nor a different slot at the same tip suffices.
        for receipt in (expected(h, 4, 1)[1], expected(h, 5, 1)[1]):
            (Path(tmp) / "receipt").write_bytes(receipt)
            acquire(lib, root, data, drain=True, refuse=True, owner_path=Path(tmp))
    guard = acquire(lib, root, data, drain=True)
    require(not lib.rx_guard_view(guard, c.byref(c.c_void_p())), "read through drain")
    close(lib, guard)


def main():
    """Limit the claim to the tested host and cooperating private processes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    host = os.uname()
    supported = sys.platform == "darwin" or (sys.platform == "linux" and host.machine in ("x86_64", "aarch64"))
    require(supported, f"unsupported reader drain host {host.sysname} {host.machine}")
    # Workers reopen the exact shared object and inherit no trusted log descriptor.
    if args.worker:
        worker(*args.worker)
        return
    print("checking scoped reader drain", host.sysname, host.release, host.machine, "-O" + args.level, flush=True)
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        # Keep the shared path and store bindings without linking the comparison adapter.
        image = verify.build_library(root, Path(__file__).with_suffix(".xlls"),
                                     ["-Dstorage_native_only"], level="-O" + args.level)
        lib = native(bind_path(bind_library(image)))
        versions, records, _ = fixture()
        hashes = [bytes(32)] + [versions[v.path[-2]].target[:32] for v in versions[1:]]
        h = History(root, versions, records, hashes, PROFILE)
        provision(lib, h, records, hashes, PROFILE, 5)
        with (root / "db/lock").open("rb") as gate, (root / "db/log").open("rb") as log:
            data = dict(gate=identity(gate.fileno()), log=identity(log.fileno()), closed_group=True,
                        store=h.identity.hex(), ack=expected(h, 5, 0)[1].hex(),
                        history=b"".join(h.entries).hex(), first=records[0].hex())
            descriptors(lib, root, data)
            inherited(lib, root, data)
            races(lib, root, data)
            refusals(lib, root, data, h)
            require(log.read() == h.log and (root / "db/tip").read_bytes() == h.tips[5]
                    and (root / "owner/receipt").read_bytes() == expected(h, 5, 0)[1], "store changed")
    print("verified scoped reader drain", host.sysname, host.machine, "-O" + args.level)


# This driver owns all private fixture lifetimes.
if __name__ == "__main__":
    main()
