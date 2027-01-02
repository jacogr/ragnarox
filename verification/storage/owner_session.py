#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Untimed differential checks for the native verification-only RXQ1 session."""

import argparse
import ctypes as c
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from generation_copy import inventory, unchanged
from incremental import BUILD, require
from live_runs import fixture
from matched import bind_library
from owner_batch import bind, invoke, packet_for, prefix, provision
from owner_suffix import recover
from payload import verify
from prefix import flip, le
from prefix_pair import directory, expected
from resume import Resumed, build
from stream_writer import history


def native(lib):
    """The native handle exclusively owns the gate and volatile index."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_session_size.restype = size
    lib.rx_session_open.argtypes = [ptr, c.c_int, ptr, size, ptr, ptr]
    lib.rx_session_submit.argtypes = [ptr, ptr, size, ptr, ptr]
    lib.rx_session_finish.argtypes = [ptr]
    lib.rx_session_open.restype = lib.rx_session_submit.restype = lib.rx_session_finish.restype = c.c_bool
    return bind(bind_library(lib))


def instrument(folder, level, *, metadata=False):
    """Count all returned read bytes and allow a lost real close result."""
    redirects = [("i64", "read", "session_read"), ("i32", "close", "fault.close")]
    source = Path(__file__).with_name("owner_session_checks.xlls").resolve()
    # The identity panel counts both metadata operations in one sequence.
    if metadata:
        source = source.with_name("owner_identity_checks.xlls")
        redirects.extend([("i32", "fstat", "metadata_stat"), ("i32", "fstatat", "metadata_statat")])
    ir = folder / "session.ll"
    subprocess.run([BUILD / "xllc", "expand", source, "-o", ir], cwd=verify.ROOT, check=True)
    text = ir.read_text()
    # Leave each shim's own syscall real, including the gate close.
    for kind, name, shim in redirects:
        before, separator, body = text.partition(f"define {kind} @{shim}(")
        wrapper, end, after = body.partition("\n}")
        call = f"call {kind} @{name}("
        redirect = f"call {kind} @{shim}("
        require(separator and end and call in wrapper and call in before + after, "missing syscall")
        text = before.replace(call, redirect) + separator + wrapper + end + after.replace(call, redirect)
    ir.write_text(text)
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    library = folder / "session.so"
    subprocess.run([clang, mode, "-fPIC", level, ir, BUILD / "storage/sqlite3.o", "-o", library], check=True)
    lib = native(c.CDLL(str(library)))
    lib.session_bytes.restype = c.c_uint64
    lib.session_guard.argtypes = [c.c_void_p]
    lib.session_guard.restype = c.c_int
    lib.rx_break.argtypes = [c.c_int]
    lib.rx_break.restype = None
    lib.rx_remaining.restype = c.c_int
    return lib


def call(lib, handle, packet, parent=None, *, reject=False):
    """Poison the borrowed input and require untouched outputs on failure."""
    data = c.create_string_buffer(packet, len(packet))
    out = c.create_string_buffer(636)
    work = (c.c_uint64 * 10)()
    c.memset(out, 0xA5, c.sizeof(out))
    c.memset(work, 0x5A, c.sizeof(work))
    before = bytes(out), bytes(work)
    args = data, len(packet), out, work
    ok = (lib.rx_session_submit(handle, *args) if parent is None
          else lib.rx_session_open(handle, parent, *args))
    c.memset(data, 0x55, len(packet))
    require(ok != reject, "session outcome")
    # No provisional result can be used after uncertainty.
    if reject:
        require((bytes(out), bytes(work)) == before, "modified refusal outputs")
        return None
    require(bytes(out) == packet[640:1276], "wrong acknowledgment")
    return tuple(work)


def expired(lib, handle, packet, parent):
    """Stale or copied owners cannot submit, reopen or close another gate."""
    call(lib, handle, packet, parent, reject=True)
    call(lib, handle, packet, reject=True)
    require(not lib.rx_session_finish(handle), "duplicate finish")


def warm_reads(case, start, end, work):
    """Predict all warm read bytes from independent paths and published extents."""
    restored = []
    # Only ancestors fetched from disk contribute restoration bytes.
    for i in range(start, end):
        path = case.old.versions[i].path
        # The path expires at every packet boundary, including direct continuation.
        if len(path) > 1 and (i == start or path[-2] != i - 1):
            restored.extend(path[:-1])
    require(work[:7] == (0,) * 7 and work[7:9] == (len(restored), end - start), "warm work")
    metadata = 2 * (282 + 213) + 2 * 213 * (end - start)
    readback = sum(262 + len(row) for row in case.records[start:end])
    ancestors = sum(len(case.records[i]) for i in restored)
    return metadata + readback + ancestors


def compare(lib, case, end, ack):
    """Admit the complete suffix after release, then read every fork independently."""
    h = prefix(case, end)
    out, _ = recover(lib, h.directory, ack, accept=True)
    catalog = expected(h, end, 0)[0]
    require(out[:len(catalog)] == catalog and not any(out[len(catalog):]), "suffix parity")
    # The capacity generator also supplies the intentionally refused successor.
    case.n = end
    stream = Resumed(lib, case, end)
    require(stream.opened, "cold admission")
    # Revisit siblings after the last acknowledged tip.
    try:
        case.paths(lib, h, stream.reader(), reversed(range(end)))
    # Release the independent reader even on oracle disagreement.
    finally:
        require(lib.rx_stream_close(stream.handle), "cold close")


def fixed(root):
    """Only log and tip may change, even on a successful packet."""
    return {name: info for name, info in inventory(root).items() if name not in ("db/log", "db/tip")}


def sequence(lib, oracle, case, base, start, stops, *, checked=False, fail_finish=False, overflow=False):
    """Compare every acknowledgment with the unchanged one-shot native oracle."""
    root = case.old.directory
    provision(lib, case, base, start)
    stable = fixed(root)
    handle = c.create_string_buffer(lib.rx_session_size())
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp, directory(root) as parent:
        twin = Path(tmp)
        shutil.copytree(root, twin, dirs_exist_ok=True)
        # Cross each packet boundary with exactly the same accepted bytes.
        for index, end in enumerate(stops):
            packet = packet_for(case, base, start, end)
            reference = invoke(oracle, twin, packet)
            require(reference is not None, "one-shot refusal")
            # Model the independent owner advancing its durable floor before submit.
            if index:
                require(packet[4:640] == ack, "unacknowledged predecessor")
            # Discard any reads by fixture setup or contention checks.
            if checked:
                lib.session_bytes()
            work = call(lib, handle, packet, None if index else parent)
            ack = packet[640:1276]
            require(work[7:] == reference[7:], "different steady work")
            # After open, no packet may include admission work.
            if index:
                predicted = warm_reads(case, start, end, work)
                # Account for every successful read independently of native counters.
                if checked:
                    require(lib.session_bytes() == predicted, "unexpected warm read volume")
            # Opening alone may admit the prefix and establish ownership.
            else:
                require(work == reference, "different initial admission")
                copied = c.create_string_buffer(bytes(handle), len(handle))
                expired(lib, copied, packet, parent)
                call(lib, handle, packet, parent, reject=True)
            # Challenge nested entry on the real handle between replies.
            if checked:
                gate = lib.session_guard(handle)
                require(gate >= 0, "nested call accepted")
            require(fixed(root) == stable, "owner or catalog changed")
            h = prefix(case, end)
            # Check both native stores against independently encoded bytes.
            for name, data in (("db/log", h.log), ("db/tip", h.tips[-1])):
                require((root / name).read_bytes() == (twin / name).read_bytes() == data, name)
            with unchanged(root):
                require(invoke(lib, root, packet) is None, "gate released between replies")
            start = end
        # A refusal after the final carry consumes the owner without a reply.
        if overflow:
            with unchanged(root):
                call(lib, handle, packet_for(case, base, end, end + 1), reject=True)
        # Finish consumes the owner even when the close result is lost.
        else:
            # Only the gate descriptor should remain.
            if fail_finish:
                lib.rx_break(1)
            require(lib.rx_session_finish(handle) != fail_finish, "finish result")
            # Prove the injected result was consumed by finish.
            if fail_finish:
                require(lib.rx_remaining() == 0, "missed gate close")
        # In the disposable image the underlying close actually succeeded.
        # Occupy its former number and prove stale cleanup cannot close it.
        held = []
        # Keep all lower descriptor numbers occupied until the stale calls return.
        try:
            # The instrumented guard exposes the original gate number.
            if checked:
                # Acquire ordinary descriptors without manipulating the session.
                while not held or held[-1] < gate:
                    held.append(os.open(root, os.O_RDONLY | os.O_DIRECTORY))
                require(held[-1] == gate, "gate number unavailable")
            expired(lib, handle, packet, parent)
            # A repeated close would invalidate this unrelated descriptor.
            if checked:
                os.fstat(gate)
        # Release only test-owned descriptors.
        finally:
            # Drop every reservation including the reused gate number.
            for fd in held:
                os.close(fd)
    compare(lib, case, end, ack)


def refusals(lib, folder):
    """A bad floor or a malformed warm packet consumes the owner before writing."""
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        case = history(root)
        provision(lib, case, 3, 5)
        first = packet_for(case, 3, 5, 10)
        next_packet = packet_for(case, 3, 10, 11)
        # A shorter capture cannot consume the stale table or value tail.
        invalid = [first, flip(next_packet, 4), flip(next_packet, 100), flip(next_packet, 639),
                   flip(next_packet, 1275), next_packet[:-1], next_packet + b"x",
                   next_packet[:1698], next_packet.ljust(8396517, b"x")]
        # Exercise count overflow and a truncated sixteen-row table.
        for count in (0, 16, 17, 2**64 - 1):
            invalid.append(next_packet[:1276] + le(count) + next_packet[1284:])
        # The value length is the final eight bytes of the 169-byte accepted row.
        for size in (0, 4194255, 4194256, 2**64 - 1):
            invalid.append(next_packet[:1445] + le(size) + next_packet[1453:])
        # Reopening the identical first packet now also exercises j=m.
        for bad in invalid:
            handle = c.create_string_buffer(lib.rx_session_size())
            with directory(root) as parent:
                call(lib, handle, first, parent)
                with unchanged(root):
                    call(lib, handle, bad, reject=True)
                    expired(lib, handle, next_packet, parent)
        compare(lib, case, 10, first[640:1276])


def main():
    """Run only as an explicit offline verification job."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--oracle-source", type=Path, default=Path(__file__).with_name("owner_batch.xlls"))
    args = parser.parse_args()
    level = "-O" + args.level
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        separate = folder / "oracle"
        separate.mkdir()
        oracle = bind(build(separate, level, args.oracle_source.resolve()))
        plain = native(build(folder, level, Path(__file__).with_suffix(".xlls")))
        measured = instrument(folder, level)
        refusals(plain, folder)
        # Exercise the ordinary and instrumented images on identical histories.
        for lib in (plain, measured):
            checked = lib is measured
            with tempfile.TemporaryDirectory(dir=folder) as target:
                sequence(lib, oracle, history(Path(target)), 3, 5, (6, 10, 11, 12, 13),
                         checked=checked, fail_finish=checked)
            # Signed Tiny spans several packets and Full switches forks.
            for name, captures in (("tiny", args.tiny), ("fallback", args.full), ("ticket", args.full)):
                # Only explicitly supplied capture sets are available.
                if captures:
                    with tempfile.TemporaryDirectory(dir=folder) as target:
                        case = history(Path(target), name, captures)
                        stops = list(range(2, case.n, 16)) + [case.n]
                        sequence(lib, oracle, case, 1, 1, stops, checked=checked)
        with tempfile.TemporaryDirectory(dir=folder) as target:
            sequence(measured, oracle, fixture(Path(target)), 1, 1007, (1008, 1024), checked=True, overflow=True)
        print("verified native session", args.level, plain.rx_session_size())


# No runtime controller or timing entry point.
if __name__ == "__main__":
    main()
