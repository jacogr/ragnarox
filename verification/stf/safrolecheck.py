#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Linked signed Safrole smoke checks from four pinned tiny trace pairs."""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / "verification"
sys.path.insert(0, str(BASE / "crypto"))
import bander
from bandercheck import View, views
from preimages import traces, verify

PAIRS = {
    1: "7c829d04d2b25195f328495a5849dd89e56f0ee4423f785067ef568fc008cf79",
    10: "0112f0530c0f3a6cdd9184830b659c308ada720ab3c7ad7662fe17b665e881e6",
    12: "7af845cff99ebcdbec57d582652a20af51363a69b024023273785d93af225a62",
    13: "50c3968886731495a145669b272f2b4cd534ef5f1671a14da008d4c8ff295af1",
}


def linked(out, source, level, path):
    """Link the optional dependency explicitly for this consumer."""
    roots = ["-I", "rx-crypto=lib/crypto", "-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs"]
    return verify.build_library(out, HERE / source, roots, level=level, libraries=(path,))


def chapter(records, n):
    """Select a complete canonical chapter."""
    return records[bytes([n]) + bytes(30)]


def flip(data, offset):
    """Change one byte while preserving all lengths."""
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def check(fn, fields, slot, expected=None, capacity=16384):
    """Negative calls must leave every destination byte intact."""
    sentinel = b"\xa5" * 16384
    dst = c.create_string_buffer(sentinel, len(sentinel))
    n = fn(views(*fields), slot, dst, capacity)
    size = -1 if expected is None else len(expected)
    # Check the tail on success and the entire destination on failure.
    if n != size or dst.raw != (expected or b"") + sentinel[max(size, 0):]:
        raise ValueError(f"slot {slot} returned {n}, expected {size} or destination mismatch")


def example(fn, root, number, digest):
    """Check fallback, contest close, handover and ticketed slots."""
    stem = root / "traces/safrole" / f"{number:08}"
    source, raw = stem.with_suffix(".json").read_bytes(), stem.with_suffix(".bin").read_bytes()
    # Authenticate both sides of the framing check.
    if hashlib.sha256(source + raw).hexdigest() != digest:
        raise ValueError(f"{stem} differs from {verify.REVISION}")
    data = json.loads(source)
    block, _, _ = traces.frame(raw, data, False)
    prior, _ = verify.snapshot(data["pre_state"])
    post, _ = verify.snapshot(data["post_state"])
    header = data["block"]["header"]
    slot = header["slot"]
    # No disputes or existing offenders occur in these four examples.
    if chapter(prior, 5) != bytes(4) or header["offenders_mark"]:
        raise ValueError("unexpected judgment context")
    fields = [block, b""] + [chapter(prior, n) for n in (4, 6, 7, 8, 9, 11)]
    targets = [chapter(post, n) for n in (4, 6, 8, 9, 11)]
    expected = b"".join(len(v).to_bytes(4, "little") + v for v in targets)
    check(fn, fields, slot, expected)
    check(fn, fields, slot - 1)
    check(fn, fields, slot, capacity=len(expected) - 1)
    seal = block.index(verify.octets(header["seal"], 96))
    entropy = block.index(verify.octets(header["entropy_source"], 96))
    offsets = [seal, entropy, entropy - 1]
    tickets = data["block"]["extrinsic"]["tickets"]
    # Exercise the first submitted ring proof independently of the signed header.
    if tickets:
        offsets.append(block.index(verify.octets(tickets[0]["signature"], 784)))
    # The first present epoch or winning payload follows its presence tag.
    if header["epoch_mark"] or header["tickets_mark"]:
        offsets.append(101 if header["epoch_mark"] else 102)
    # Alter seal, entropy proof, author, ticket proof and present markers separately.
    for offset in offsets:
        check(fn, [flip(block, offset), *fields[1:]], slot)
    # Preserve the signed bytes while changing only the selected prior sealer.
    if not header["epoch_mark"]:
        contest = fields[2]
        mode = 1 + 336 * contest[0] + 144
        width = 32 if contest[mode] else 33
        selected = mode + 1 + width * (slot % 12)
        changed = fields.copy()
        changed[2] = flip(contest, selected)
        check(fn, changed, slot)
        # A ticketed slot also commits to the individual attempt byte.
        if width == 33:
            changed[2] = flip(contest, selected + 32)
            check(fn, changed, slot)
    # Switch posterior seed inputs separately, including across handover.
    seed = 2 if header["epoch_mark"] else 3
    # Without submissions only the seal consumes a seed.
    for index in (seed - 1, seed) if tickets else (seed,):
        changed = fields.copy()
        changed[3] = flip(fields[3], 32 * index)
        check(fn, changed, slot)


def main():
    """Only these linked checks require the native verifier."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    root = parser.parse_args().root
    path = bander.build()
    # Load a distinct image for each optimization level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as directory:
            lib = linked(Path(directory), "safroleblock.xlls", level, path)
            bander.initialize(lib, root, 6)
            fn = lib.rx_safrole_block
            fn.argtypes = [c.POINTER(View), c.c_uint32, c.c_void_p, c.c_uint64]
            fn.restype = c.c_int64
            # Verify all five computed chapters before exercising negative paths.
            for number, digest in PAIRS.items():
                example(fn, root, number, digest)
            print(level, "four signed Safrole steps and rejection checks passed")


# Isolated cases reuse the explicit linkage helper.
if __name__ == "__main__":
    main()
