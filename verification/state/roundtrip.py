#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare typed tiny state entries with pinned, locally supplied trace bytes."""

import argparse
import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "trie"))
import sweep
import verify


def native(out):
    """Compile the state bridge with the same toolchain as raw verification."""
    imports = ["-I", "rx-types=types", "-I", "rx-codecs=codecs", "-I", "rx-merkle=merkle"]
    lib = verify.build_library(out, HERE / "bridge.xlls", imports)
    lib.rx_component.argtypes = [c.c_uint8, c.c_void_p]
    lib.rx_component.restype = None
    lib.rx_roundtrip.argtypes = [c.c_uint8, c.c_void_p, c.c_uint64, c.c_void_p, c.c_void_p]
    lib.rx_roundtrip.restype = c.c_bool
    lib.rx_history.argtypes = [c.c_void_p, c.c_uint64] * 3
    lib.rx_history.restype = c.c_int32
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


def check(lib, label, entries):
    """Derive each expected key, decode its value and compare every re-encoded byte."""
    key = c.create_string_buffer(31)
    # C(1), C(2), C(3) and C(16) are mandatory even when every authorizer pool is empty.
    for chapter in (1, 2, 3, 16):
        lib.rx_component(chapter, key)
        # Compare with the independent chapter layout before dictionary lookup.
        if key.raw != bytes([chapter]) + bytes(30) or key.raw not in entries:
            raise ValueError(f"{label} C({chapter}): missing or incorrect key")
        value = entries[key.raw]
        out = c.create_string_buffer(len(value))
        stage = c.create_string_buffer(len(value))
        # The native bridge requires complete consumption of input and output.
        if not lib.rx_roundtrip(chapter, value, len(value), out, stage):
            raise ValueError(f"{label} C({chapter}): codec rejected {len(value)} bytes")
        # A successful parse alone cannot detect field reordering on write.
        if out.raw != value:
            raise ValueError(f"{label} C({chapter}): re-encoded bytes differ")


def family_checks(lib, root, checks):
    """Release each step before loading the next one."""
    snapshots = steps = nonempty = 0
    history = bytes([3]) + bytes(30)
    outputs = bytes([16]) + bytes(30)
    # Manifest order always starts at genesis.
    for name, digest in checks.items():
        before, after = sweep.step_states(root, name, digest, snapshots == 0)
        # Only numbered files carry a pre-state.
        if before is not None:
            check(lib, name + " pre", before[0])
            snapshots += 1
        check(lib, name, after[0])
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
        # Check the whole pinned inventory only on explicit request.
        if args.all:
            total = comparisons = active = 0
            # Reuse the raw runner's pinned manifests and exact-width checks.
            for family, (steps, digest) in sweep.FAMILIES.items():
                checks = sweep.manifest(args.root, family, steps, digest)
                count, pairs, nonempty = family_checks(lib, args.root, checks)
                print(f"{family} snapshots={count} appends={pairs} nonempty={nonempty}", flush=True)
                total += count
                comparisons += pairs
                active += nonempty
            print(f"Matched belts and newest superpeaks={comparisons} nonempty={active} empty={comparisons-active}")
        # The small check requires only the existing pinned fallback genesis.
        else:
            state = verify.load_file(args.root, verify.GENESIS)["state"]
            check(lib, verify.GENESIS, verify.snapshot(state)[0])
            total = 1
    print(f"{verify.REVISION} C(1), C(2), C(3) and C(16) passed, snapshots={total}")


# Keep the adapter importable for generated tests.
if __name__ == "__main__":
    main()
