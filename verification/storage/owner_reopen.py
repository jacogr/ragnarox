#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reopen an acknowledged RXV1 without a host history and compare every path."""

import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from incremental import BUILD, digest, require
from prefix import flip, le
from prefix_pair import attempt, directory, expected, locked, prepare, reseal
from resume import Resumed, bind, build, projected
from stream_writer import Stream, history


def native(lib):
    """Bind the fixed replay workspace and counted catalog buffers."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_ack_count.argtypes = [ptr, size, ptr]
    lib.rx_ack.argtypes = [ptr, c.c_int, c.c_int, ptr, ptr, size, size, ptr, size] + [ptr] * 9
    lib.rx_ack_count.restype = lib.rx_ack.restype = c.c_bool
    return bind(lib)


def reopen(lib, root, identity, receipt, oracle=None, *, untouched=False):
    """Allocate only from the independently bounded acknowledgment."""
    count = c.c_uint64()
    require(len(identity) == 97 and lib.rx_ack_count(receipt, len(receipt), c.byref(count)), "dimensions")
    n = count.value
    sizes = (c.c_uint64 * 5)()
    lib.rx_sizes(sizes)
    buf = c.create_string_buffer
    handle, ack = buf(lib.rx_stream_size()), buf(receipt)
    locations, targets, keys = buf(n * lib.rx_location_bytes()), buf(n * 97), buf(n * 32)
    cache, rows = buf(217 + 177 * n), buf(169 * n)
    scratch, path = buf(4194304), buf(8388608)
    cells, edits = buf(65536 * sizes[1]), buf(4096 * sizes[2])
    work = (c.c_uint64 * 5)()
    with unchanged(root), directory(root) as parent, directory(root / "owner") as owner:
        ok = lib.rx_ack(handle, parent, owner, identity, ack, len(receipt), n, cache, len(cache),
                        rows, locations, targets, keys, scratch, path, cells, edits, work)
        require(ok == (oracle is not None), "unexpected reopen result")
        # A damaged commitment must fail before even the first row is unpacked.
        if untouched:
            require(not any(bytes(rows)), "unauthenticated rows")
        # Rejection cannot expose a reader or a partial traversal.
        if not ok:
            require(not lib.rx_stream_reader(handle) and not any(work), "partial reader")
            return
        # The oracle and all accepted history are constructed after admission.
        try:
            # Expire every transient borrow before reading any reconstructed path.
            for temp in (ack, cache, rows, scratch, path, cells, edits):
                c.memset(temp, 0x55, len(temp))
            case = history(root, *oracle)
            require(n == case.n and case.old.identity == identity, "wrong fixture")
            require(tuple(work[:2]) == projected(case.old.versions, n, True)[:2], "path work")
            reader = lib.rx_stream_reader(handle)
            require(reader, "missing reader")
            case.paths(lib, case.old, reader, reversed(range(n)))
        # Require a checked close before the parent probes the same lock.
        finally:
            require(lib.rx_stream_close(handle), "ack close")
        require(not lib.rx_stream_reader(handle), "expired reader")


def controls(lib, case, inputs, catalog, ack):
    """Distinguish trusted selection failures from authenticated invalid rows."""
    h, n = case.old, case.n
    root = h.directory
    selected, alternate = root / "db/rxv.b", root / "db/rxv.a"
    receipt, tip, log = root / "owner/receipt", root / "db/tip", root / "db/log"
    old, floor = expected(h, n - 1, 0)
    # Reject even correctly sealed impossible dimensions before consuming storage.
    invalid = ack[:4] + bytes([2]) + ack[5:-32]
    # Cover slot values outside the two fixed names as well as malformed envelopes.
    for bad in (ack[:-1], ack + b"x", flip(ack, -1), reseal(ack, 0), invalid + digest(invalid)):
        require(not lib.rx_ack_count(bad, len(bad), c.byref(c.c_uint64())), "ack framing")
    # Generation is little endian immediately after the embedded identity.
    for value in (0, lib.rx_stream_limit() + 1, 2**64 - 1):
        body = ack[:106] + le(value) + ack[114:-32]
        require(not lib.rx_ack_count(body + digest(body), 282, c.byref(c.c_uint64())), "ack count")
    # The external mode byte must be canonical before any typed boolean load.
    for mode in (1, 2, 254, 255):
        invalid_id = h.identity[:-1] + bytes([mode])
        reopen(lib, root, invalid_id, ack, untouched=True)
        other = history(root)
        other.old.identity = invalid_id
        with unchanged(root):
            require(not Resumed(lib, other, n).opened, "manifest mode")
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp, unchanged(Path(tmp)):
            other.old.directory = Path(tmp)
            require(not Stream(lib, other, n).opened, "fresh mode")
    reopen(lib, root, flip(h.identity, 0), ack)
    reopen(lib, root, h.identity, floor)
    with locked(lib, root):
        reopen(lib, root, h.identity, ack)
    alternate.write_bytes(catalog)
    # Both files can be identical and still fail an independently selected slot.
    reopen(lib, root, h.identity, expected(h, n, 0)[1], untouched=True)
    selected.unlink()
    reopen(lib, root, h.identity, ack)
    # Only the existing manifest-backed mode can recover a missing cache.
    with unchanged(root), attempt(lib, root, inputs, ack) as (_, recovered, owner):
        require((recovered, owner) == (catalog, ack), "manifest fallback")
    # A symlink to the correct bytes cannot stand in for the selected member.
    selected.symlink_to("rxv.a")
    reopen(lib, root, h.identity, ack)
    selected.unlink()
    selected.write_bytes(catalog)
    alternate.write_bytes(old)
    receipt.unlink()
    reopen(lib, root, h.identity, ack)
    # An entire older, locally consistent store still fails against a newer acknowledgment.
    receipt.write_bytes(floor)
    tip.write_bytes(h.tips[-2])
    log.write_bytes(h.log[:-262 - case.old.versions[-1].size])
    reopen(lib, root, h.identity, ack)
    receipt.write_bytes(ack)
    tip.write_bytes(h.tips[-1])
    log.write_bytes(h.log)
    # Exercise exact lengths, rollback, mutation damage and unpublished staging.
    for file, variants in (
        (receipt, (ack[:-1], ack + b"x", reseal(ack, 4), flip(ack, -1))),
        (selected, (catalog[:-1], catalog + b"x", flip(catalog, -1), old)),
        (tip, (h.tips[-2], flip(h.tips[-1], -1))),
        (log, (h.log[:-1], h.log + b"x", flip(h.log, 262))),
    ):
        original = file.read_bytes()
        # Restore from the fixture only after native refusal and inventory comparison.
        for data in variants:
            file.write_bytes(data)
            reopen(lib, root, h.identity, ack, untouched=file == selected)
        file.write_bytes(original)
    parent = 217 + 177 * 3 + 97
    sibling = h.entries[2][:32]
    require(h.entries[1][32:64] == h.entries[2][32:64] and sibling != h.entries[1][:32], "siblings")
    # Also supply matching invented commitments to reach semantic checks beyond authentication.
    for damaged in (flip(catalog, 0), flip(catalog, 4), flip(catalog, 217 + 32),
                    flip(catalog, 217 + 64), flip(catalog, 217 + 129), flip(catalog, 217 + 169),
                    catalog[:parent] + sibling + catalog[parent + 32:],
                    catalog[:378] + le(2**64 - 1) + catalog[386:],
                    catalog[:-8] + le(2**64 - 1)):
        selected.write_bytes(damaged)
        body = ack[:218] + digest(damaged)
        replacement = body + digest(body)
        receipt.write_bytes(replacement)
        reopen(lib, root, h.identity, ack, untouched=True)
        reopen(lib, root, h.identity, replacement)
    receipt.write_bytes(ack)
    selected.write_bytes(catalog)
    with locked(lib, root):
        pass


def exercise(lib, name, captures=None):
    """Provision independently, then start a reader with no inherited handles."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        case = history(root, name, captures)
        h, n = case.old, case.n
        slot = int(name != "ticket")
        inputs = prepare(lib, h, case.records, n - slot)
        catalog, ack = expected(h, n, slot)
        # Publish the alternate slot through the existing manifest protocol.
        if slot:
            with attempt(lib, root, inputs, expected(h, n - 1, 0)[1], publish=True) as (_, data, owner):
                require((data, owner) == (catalog, ack), "provision")
        # Mutate only disposable synthetic fixtures.
        if name == "fork":
            controls(lib, case, inputs, catalog, ack)
        cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root, h.identity.hex(), ack.hex(), name]
        # Capture files are consulted only after successful native admission.
        if captures:
            cmd.extend(["--captures", captures])
        with unchanged(root):
            subprocess.run(cmd, check=True)


def main():
    """Exercise both index profiles in separate offline invocations."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--large", action="store_true")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=5)
    parser.add_argument("--captures", type=Path)
    args = parser.parse_args()
    # Load the same native image without reconstructing the external history.
    if args.worker:
        image, root, identity, ack, name = args.worker
        reopen(native(c.CDLL(image)), Path(root), bytes.fromhex(identity), bytes.fromhex(ack), (name, args.captures))
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = native(build(Path(tmp), "-O" + args.level, Path(__file__).with_name("resume.xlls"), args.large))
        exercise(lib, "fork")
        # Cover the signed checkpoint transitions when available.
        if args.tiny:
            exercise(lib, "tiny", args.tiny)
        # Check both signed Full families and both slot directions.
        if args.full:
            exercise(lib, "fallback", args.full)
            exercise(lib, "ticket", args.full)
    print("verified exact acknowledged reopen", lib.rx_stream_limit(), "-O" + args.level)


# Workers never provision fixtures.
if __name__ == "__main__":
    main()
