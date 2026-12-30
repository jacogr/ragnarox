#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Focused linked interoperability checks using pinned public JAM data."""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import sys
import tempfile

import bander

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(bander.ROOT / "verification/trie"))
import verify

RINGS = {
    "tiny/publish-tickets-no-mark-2": "56caec6ad687e7832a783a1c163494449c61c0a7dcaab01ddf0c4475c1b02f68",
    "full/publish-tickets-no-mark-2": "b62c158c4e034bc5b9d0fc3aae263f37059733518303e56119b14a84c77c6312",
    "full/enact-epoch-change-with-set-resize-2": "3c5229774efb91e946f1906e71234053bd51c1ad4a0f0cec94ecea0ee8120c29",
    "tiny/tickets-with-new-offender-nulled-1": "4500c315dcc7e32679b89a50c83002f5c9e558fbc891d3ec16f22de9847a93c3",
}


class View(c.Structure):
    """Borrow opaque bytes and retain embedded zeroes."""

    _fields_ = [("data", c.c_char_p), ("length", c.c_uint64)]


def views(*fields):
    """ctypes retains each original byte range through the native call."""
    return (View * len(fields))(*(View(v, len(v)) for v in fields))


def pinned(path, digest):
    """Authenticate the original file before extracting a focused example."""
    raw = path.read_bytes()
    # Do not silently use examples from a different revision.
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"{path} differs from {verify.REVISION}")
    return raw


def bind(lib):
    """Set widths explicitly on every foreign call."""
    ptr = c.c_void_p
    init = lib.rx_check_init
    init.argtypes = [c.c_uint64, ptr]
    lib.rx_check_commit.argtypes = lib.rx_check_ring.argtypes = [c.c_uint64, ptr, ptr]
    lib.rx_check_thin.argtypes = [ptr, ptr]
    init.restype = lib.rx_check_commit.restype = lib.rx_check_ring.restype = lib.rx_check_thin.restype = c.c_bool


def check(fn, *args, size=32, accept=True):
    """Require the requested status and no partial writes on failure."""
    sentinel = b"\xa5" * size
    dst = c.create_string_buffer(sentinel, size)
    # A rejected signature cannot publish its output point's hash.
    if fn(*args, dst) != accept or (not accept and dst.raw != sentinel):
        raise ValueError(f"{fn.__name__} status or destination mismatch")
    return dst.raw


def rings(lib, root):
    """Use actual validator counts with the profile-specific SRS setup."""
    # The resized full ring has only six keys, like tiny, but a different setup.
    for name, digest in RINGS.items():
        capacity = 6 if name.startswith("tiny/") else 1023
        source = json.loads(pinned(root / "stf/safrole" / (name + ".json"), digest))
        state = source["post_state"]
        keys = b"".join(verify.octets(k["bandersnatch"], 32) for k in state["gamma_k"])
        commitment = verify.octets(state["gamma_z"], 144)
        # This also checks the GP padding rule in the nullified validator case.
        if check(lib.rx_check_commit, capacity, views(keys), size=144) != commitment:
            raise ValueError(f"{name} commitment mismatch")
        check(lib.rx_check_commit, capacity, views(keys[:-1]), size=144, accept=False)
        item = source["input"]["extrinsic"][0]
        attempt = item["attempt"]
        signature = verify.octets(item["signature"], 784)
        context = b"jam_ticket_seal" + verify.octets(state["eta"][2], 32) + bytes([attempt])
        identifier = check(lib.rx_check_ring, capacity, views(commitment, context, signature))
        # Verify the exact score and entry index against the published accumulator.
        if {"id": "0x" + identifier.hex(), "attempt": attempt} not in state["gamma_a"]:
            raise ValueError(f"{name} missing ticket")
        check(lib.rx_check_ring, capacity, views(commitment, context + b"x", signature), accept=False)
        check(lib.rx_check_ring, capacity, views(commitment, context, signature[:-1]), accept=False)


def thin(lib, root):
    """Verify a fallback header and bind the second proof to its seal output."""
    folder = root / "traces/fuzzy"
    data = pinned(folder / "00000001.bin", "3f833fe901769811bad0d776f80651f9769987bffc11ba17083adb435e3a423d")
    example = json.loads(pinned(folder / "00000001.json",
                                "ff133a1dda0c28f0aab62329bdbf2b7863cd9cffccead9b001f9423036dbbf91"))
    header = example["block"]["header"]
    records = {verify.octets(r["key"]): verify.octets(r["value"]) for r in example["pre_state"]["keyvals"]}
    active = records[bytes([8]) + bytes(30)]
    entropy = records[bytes([6]) + bytes(30)]
    offset = 1 + header["author_index"] * 336
    key = active[offset:offset + 32]
    seal = verify.octets(header["seal"], 96)
    source = verify.octets(header["entropy_source"], 96)
    # This pinned header has no epoch, winning ticket or offender entries.
    position = data.index(seal)
    unsigned = data[position - 201:position]
    # Require the known parent and the closing entropy and empty marker.
    if not unsigned.startswith(verify.octets(header["parent"], 32)) or unsigned[-97:] != source + b"\0":
        raise ValueError("unexpected fallback header framing")
    context = b"jam_fallback_seal" + entropy[96:]
    result = check(lib.rx_check_thin, views(key, context, unsigned, seal))
    check(lib.rx_check_thin, views(key, context, unsigned[:-1], seal), accept=False)
    check(lib.rx_check_thin, views(key[:-1], context, unsigned, seal), accept=False)
    check(lib.rx_check_thin, views(key, b"jam_entropy" + result, b"", source))
    check(lib.rx_check_thin, views(key, b"jam_entropy" + bytes(32), b"", source), accept=False)


def main():
    """Run only when explicitly selected with a local vector checkout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    root = parser.parse_args().root
    path = bander.build()
    srs = (root / "stf/safrole/zcash-srs-2-11-uncompressed.bin").read_bytes()
    # One shared setup per profile, verified again on each initialization.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=bander.ROOT / "build") as directory:
            lib = verify.build_library(Path(directory), HERE / "banderbridge.xlls",
                                       ["-I", "rx-crypto=lib/crypto"], level=level, libraries=(path,))
            bind(lib)
            # Exercise cold and warm starts and reject altered or truncated SRS bytes.
            for capacity in (6, 1023):
                # Before setup the library must fail closed even on a well-sized input.
                if level == "-O0":
                    check(lib.rx_check_commit, capacity, views(bytes(192)), size=144, accept=False)
                bander.initialize(lib, root, capacity)
                # Prove that setup reached the linked instance before a second init.
                check(lib.rx_check_commit, capacity, views(bytes(192)), size=144)
                # Repeated initialization still authenticates the bytes.
                if not lib.rx_check_init(capacity, views(srs)) or lib.rx_check_init(capacity, views(srs[:-1])):
                    raise ValueError("setup length or repeat failure")
                # A warm cache must not conceal a changed parameter file.
                if lib.rx_check_init(capacity, views(bytes(len(srs)))):
                    raise ValueError("wrong SRS accepted")
            rings(lib, root)
            thin(lib, root)
            print(level, "four commitments, four tickets, fallback seal and entropy proof matched")


# Importing this module never initializes the Rust verifier.
if __name__ == "__main__":
    main()
