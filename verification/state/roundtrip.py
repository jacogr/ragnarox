#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare typed tiny state entries with pinned, locally supplied trace bytes."""

import argparse
from collections import Counter
import ctypes as c
import hashlib
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "trie"))
import sweep
import verify

CHAPTERS = tuple(range(1, 17))


def native(out):
    """Compile the state bridge with the same toolchain as raw verification."""
    imports = ["-I", "rx-types=types", "-I", "rx-codecs=codecs", "-I", "rx-merkle=merkle"]
    lib = verify.build_library(out, HERE / "bridge.xlls", imports)
    lib.rx_component.argtypes = [c.c_uint8, c.c_void_p]
    lib.rx_component.restype = None
    lib.rx_account.argtypes = [c.c_uint32, c.c_void_p]
    lib.rx_account.restype = None
    lib.rx_preimage.argtypes = [c.c_uint32, c.c_void_p, c.c_void_p, c.c_uint64, c.c_void_p]
    lib.rx_request.argtypes = [c.c_uint32, c.c_void_p, c.c_uint32, c.c_void_p, c.c_uint64, c.c_void_p, c.c_void_p]
    lib.rx_preimage.restype = lib.rx_request.restype = c.c_bool
    lib.rx_roundtrip.argtypes = [c.c_uint8, c.c_void_p, c.c_uint64, c.c_void_p, c.c_void_p]
    lib.rx_roundtrip.restype = c.c_bool
    lib.rx_history.argtypes = [c.c_void_p, c.c_uint64] * 3
    lib.rx_history.restype = c.c_int32
    lib.rx_state_size.restype = c.c_uint64
    # Match the stride of the host key and byte-view record before passing arrays.
    if lib.rx_state_size() != c.sizeof(verify.Entry):
        raise ValueError("state entry ABI mismatch")
    lib.rx_map.argtypes = [c.c_void_p, c.c_uint64, c.c_void_p]
    lib.rx_map.restype = c.c_bool
    return lib


def reconstruct(lib, prior, post, outputs):
    """Compare the updated belt and newest superpeak, returning output count."""
    result = lib.rx_history(prior, len(prior), post, len(post), outputs, len(outputs))
    # Preserve the specific first mismatch in the step diagnostic.
    if result < 0:
        messages = {-1: "invalid input or insufficient fixture capacity",
                    -2: "belt mismatch", -3: "missing newest block", -4: "superpeak mismatch"}
        raise ValueError(messages[result])
    return result


def encode(lib, label, chapter, value):
    """Require one complete value and return the actual re-encoded bytes."""
    out = c.create_string_buffer(len(value))
    stage = c.create_string_buffer(len(value))
    # The native bridge requires complete consumption of input and output.
    if not lib.rx_roundtrip(chapter, value, len(value), out, stage):
        raise ValueError(f"{label} C({chapter}): codec rejected {len(value)} bytes")
    # Keep a byte-level check in addition to the resulting trie identity.
    if out.raw != value:
        raise ValueError(f"{label} C({chapter}): re-encoded bytes differ")
    return out.raw


def record_key(service, prefix, digest):
    """Independently identify a candidate with all 31 bytes before native checks."""
    suffix = hashlib.blake2b(prefix.to_bytes(4, "little") + digest, digest_size=32).digest()
    key = bytearray(31)
    key[:8:2] = service
    key[1:8:2] = suffix[:4]
    key[8:] = suffix[4:27]
    return bytes(key)


def records(lib, label, entries, result):
    """Recognize self-identifying preimages and their hash/length request rows."""
    key = c.create_string_buffer(31)
    preimages = requests = 0
    # Retain opaque keys unless all details of their logical input are known.
    for raw, value in entries.items():
        # Chapters and accounts have no hashed tail.
        if not any(raw[8:]):
            continue
        service = raw[:8:2]
        digest = hashlib.blake2b(value, digest_size=32).digest()
        # A leading service index alone cannot distinguish storage from preimages.
        if raw != record_key(service, 0xfffffffe, digest):
            continue
        index = int.from_bytes(service, "little")
        # Check the protocol constructor and raw payload independently.
        if not lib.rx_preimage(index, digest, value, len(value), key) or key.raw != raw:
            raise ValueError(f"{label} preimage {raw.hex()}: mapping mismatch")
        result[key.raw] = value
        preimages += 1
        request = record_key(service, len(value), digest)
        # accounts.tex requires a request for every live preimage.
        if request not in entries:
            raise ValueError(f"{label} preimage {raw.hex()}: missing request")
        times = entries[request]
        encoded = c.create_string_buffer(len(times))
        # Check the exact native key and independently re-encoded slot sequence.
        if not lib.rx_request(index, digest, len(value), times, len(times), key, encoded) or key.raw != request:
            raise ValueError(f"{label} request {request.hex()}: mapping mismatch")
        result[key.raw] = encoded.raw
        requests += 1
    return preimages, requests


def mapped_root(lib, label, result, expected):
    """Supply positional chapters and strictly ordered extra keys to the native map."""
    chapters = [bytes([index]) + bytes(30) for index in CHAPTERS]
    extras = sorted(result.keys() - set(chapters))
    items = verify.array([(key, result[key]) for key in chapters + extras])
    root = c.create_string_buffer(32)
    # A failed map or trie build does not publish an identity.
    if not lib.rx_map(items, len(items), root):
        raise ValueError(f"{label}: mapping failed or fixture capacity exceeded")
    verify.compare(label, root, expected)


def check(lib, label, snapshot, totals):
    """Replace typed entries, preserve opaque records and verify the resulting root."""
    entries, expected = snapshot
    result = entries.copy()
    key = c.create_string_buffer(31)
    typed = 0
    # Require each supported chapter even when its collections are empty.
    for chapter in CHAPTERS:
        lib.rx_component(chapter, key)
        # Compare with the independent chapter layout before dictionary lookup.
        if key.raw != bytes([chapter]) + bytes(30) or key.raw not in entries:
            raise ValueError(f"{label} C({chapter}): missing or incorrect key")
        result[key.raw] = encode(lib, label, chapter, entries[key.raw])
        typed += 1
    accounts = 0
    # Match the entire sparse account key, since record keys can start with ff.
    for raw, value in entries.items():
        # Skip all keys outside the sparse account layout.
        if raw[0] != 255 or any(raw[2:8:2]) or any(raw[8:]):
            continue
        service = int.from_bytes(raw[1:8:2], "little")
        lib.rx_account(service, key)
        # Compare the native constructor before replacing this exact row.
        if key.raw != raw:
            raise ValueError(f"{label} account {service}: key mismatch")
        result[key.raw] = encode(lib, f"{label} service {service}", 255, value)
        accounts += 1
    preimages, requests = records(lib, label, entries, result)
    mapped_root(lib, label, result, expected)
    opaque = len(entries) - typed - accounts - preimages - requests
    totals.update(chapters=typed, accounts=accounts, preimages=preimages, requests=requests,
                  passthrough=opaque, roots=1)


def family_checks(lib, root, checks, totals):
    """Release each step before loading the next one."""
    snapshots = steps = nonempty = 0
    history = bytes([3]) + bytes(30)
    outputs = bytes([16]) + bytes(30)
    # Manifest order always starts at genesis.
    for name, digest in checks.items():
        before, after = sweep.step_states(root, name, digest, snapshots == 0)
        # Only numbered files carry a pre-state.
        if before is not None:
            check(lib, name + " pre", before, totals)
            snapshots += 1
        check(lib, name, after, totals)
        # Only a complete pre/post pair defines an accumulation append.
        if before is not None:
            try:
                count = reconstruct(lib, before[0][history], after[0][history], after[0][outputs])
            # Identify the exact step before stopping the sweep.
            except ValueError as exc:
                raise ValueError(f"{name}: {exc}") from exc
            steps += 1
            nonempty += int(count > 0)
        snapshots += 1
        del before, after
    return snapshots, steps, nonempty


def main():
    """Default to one small fixture and keep the wider sweep on master."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--all", action="store_true", help="check all eight tiny families")
    args = parser.parse_args()
    build = verify.ROOT / "build"
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build) as temp:
        lib = native(Path(temp))
        totals = Counter()
        # Check the whole pinned inventory only on explicit request.
        if args.all:
            total = comparisons = active = 0
            # Reuse the raw runner's pinned manifests and exact-width checks.
            for family, (steps, digest) in sweep.FAMILIES.items():
                checks = sweep.manifest(args.root, family, steps, digest)
                count, pairs, nonempty = family_checks(lib, args.root, checks, totals)
                print(f"{family} snapshots={count} appends={pairs} nonempty={nonempty}", flush=True)
                total += count
                comparisons += pairs
                active += nonempty
            print(f"Matched belts and newest superpeaks={comparisons} nonempty={active} empty={comparisons-active}")
        # The small check requires only the existing pinned fallback genesis.
        else:
            state = verify.load_file(args.root, verify.GENESIS)["state"]
            check(lib, verify.GENESIS, verify.snapshot(state), totals)
            total = 1
    print(" ".join(f"{key}={value}" for key, value in totals.items()))
    print(f"{verify.REVISION} chapters {CHAPTERS} passed, snapshots={total}")


# Keep the adapter importable for generated tests.
if __name__ == "__main__":
    main()
