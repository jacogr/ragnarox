#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify pinned tiny RawState snapshots offline. No block or service is executed."""

import argparse
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REVISION = "3044cc34256adc5fad4699935d04c24a41e7e5cd"
GENESIS = "traces/fallback/genesis.json"
LEGACY = "trie/trie.json"
# SHA-256 of each original file, including its JSON formatting.
FILES = {
    LEGACY: "fb5a172c4ef6cd5ffb7329fccc91b6160eed0d19d7a7f26e4390b5167270cd13",
    "traces/fallback/00000020.json": "a267f7bc053693692dcb8f8c7134772ab3d674fb0709c3b2da6e71dbba40446d",
    "traces/fallback/genesis.json": "6db9fafaf845d6b6f37862b08e7ea5a0df72e3907e55137bf69a21b6b5d99e86",
    "traces/fuzzy/00000020.json": "f5b3cc6c9303ea1c26899bf87fc511a215acae0fca73294f40bce2024f8bfce3",
    "traces/fuzzy_light/00000020.json": "58c3409d338896dda904cdbfccc9e83151f2308c3a653955ec65c2458b1b34ba",
    "traces/preimages/00000020.json": "39074615351913882d0b786853d5cccf92e2ecd02ef7f9890a2d7da5bfccda23",
    "traces/preimages_light/00000020.json": "1c45249ed134c53e24e12e99b7a30c39c1396f015e7bcf25ca7b44de76ea4d1f",
    "traces/safrole/00000020.json": "b1509691fde3ce1bd18b8320769121a607feb323a926a050475430d7d6ed6634",
    "traces/storage/00000020.json": "56736f1e846663fcb640225cd94a5d7f089a5e56d49fdb9a3719de53f3da666a",
    "traces/storage_light/00000020.json": "2d11535f238b1328da25956c69fa7bb82d07964db5b80fbbfef7ff1da74c95d0",
}


def load_file(root, name):
    """Authenticate the original bytes before parsing the external JSON."""
    raw = (root / name).read_bytes()
    # Reject reformatted or substituted files before parsing any state.
    if hashlib.sha256(raw).hexdigest() != FILES[name]:
        raise ValueError(f"{name}: expected the unchanged file at {REVISION}")
    return json.loads(raw)


def octets(value, size=None):
    """Decode 0x-prefixed even-length octets and enforce fixed fields."""
    # Require the trace schema's explicit hex marker even on empty values.
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("expected prefixed hex bytes")
    data = bytes.fromhex(value[2:])
    # Reject whitespace accepted by fromhex and wrong widths on fixed fields.
    if len(value) != 2 + len(data) * 2 or (size is not None and len(data) != size):
        raise ValueError("invalid octet length")
    return data


def snapshot(state):
    """Preserve key order and value bytes, rejecting duplicates before diffing."""
    expected = octets(state["state_root"], 32)
    entries = {}
    # Retain input order to exercise the native sort.
    for pair in state["keyvals"]:
        key = octets(pair["key"], 31)
        # Catch duplicates before assignment discards the previous value.
        if key in entries:
            raise ValueError("duplicate state key")
        entries[key] = octets(pair["value"])
    return entries, expected


def legacy_snapshot(case):
    """Project only historical fixture keys after checking all 31-byte prefixes."""
    pairs = [(octets("0x" + key, 32)[:31], value) for key, value in case["input"].items()]
    # Two source keys with one prefix would change the historical partition.
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("colliding legacy key prefixes")
    entries = {key: octets("0x" + value) for key, value in pairs}
    return entries, octets("0x" + case["output"], 32)


def diff(before, after):
    """Order raw edits by operation, keeping an empty value distinct from deletion."""
    deleted = [(k, b"") for k in before if k not in after]
    changed = [(k, v) for k, v in after.items() if k in before and before[k] != v]
    added = [(k, v) for k, v in after.items() if k not in before]
    return deleted + changed + added, (len(deleted), len(changed), len(added))


class Entry(c.Structure):
    """Native 31-byte key and borrowed byte slice on supported LP64 targets."""

    _fields_ = [("key", c.c_uint8 * 31), ("data", c.c_char_p), ("length", c.c_uint64)]


def array(pairs):
    """ctypes retains each bytes object. The explicit length includes all zeroes."""
    return (Entry * len(pairs))(*(Entry((c.c_uint8 * 31).from_buffer_copy(k), v, len(v)) for k, v in pairs))


def build_library(out, source, imports, *, level="-O3", libraries=()):
    """Build a local verification bridge with the repository toolchain."""
    # Only the two repository test configurations are supported here.
    if level not in ("-O0", "-O3"):
        raise ValueError("unsupported optimization level")
    obj = out / "bridge.o"
    library = out / "bridge.so"
    subprocess.run([ROOT / "tools/native-xllc", "build", source, *imports,
                    "-I", "rx-trie=trie", "-I", "rx-hash=lib/hash", "-I", "lib=vendor/xllc-lib/lib",
                    "-I", "llvm=vendor/xllc-bindings/bindings/llvm", "--clang-arg=-fPIC",
                    level, "--emit=obj", "-o", obj], cwd=ROOT, check=True)
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    subprocess.run([clang, mode, obj, *libraries, "-o", library], check=True)
    return c.CDLL(str(library))


def compile_bridge(out):
    """Match the native trie bridge to its caller-owned buffers."""
    lib = build_library(out, HERE / "bridge.xlls", [])
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_entry_size.restype = lib.rx_slot_size.restype = size
    # Avoid passing arrays with a mismatched native stride.
    if lib.rx_entry_size() != c.sizeof(Entry):
        raise ValueError("unexpected entry layout")
    lib.rx_rebuild.argtypes = [ptr, size, ptr, ptr]
    lib.rx_edits.argtypes = [ptr, size, ptr, size, ptr, size, size, size, ptr, ptr]
    lib.rx_rebuild.restype = lib.rx_edits.restype = c.c_bool
    return lib


def compare(label, actual, expected):
    """Report the fixture and both identities on a mismatch."""
    # Show the first differing commitment alongside the supplied root.
    if actual.raw != expected:
        raise ValueError(f"{label}: got {actual.raw.hex()}, expected {expected.hex()}")


def rebuild(lib, label, state, *, verbose=True):
    """Check a full rebuild against the supplied state_root."""
    entries, expected = state
    items = array(entries.items())
    order = (c.c_uint64 * len(items))()
    root = c.create_string_buffer(32)
    # Only a successful rebuild initializes the output.
    if not lib.rx_rebuild(items, len(items), order, root):
        raise ValueError(f"{label}: rebuild failed")
    compare(label, root, expected)
    # The typed runner reports aggregate counts across repeated snapshots.
    if verbose:
        print(f"{label}  {len(items)} entries  {expected.hex()}")


def replay(lib, label, before, after):
    """Compare both supplied roots with one live pool across an exact raw diff."""
    initial = array(before[0].items())
    changes, counts = diff(before[0], after[0])
    edits = array(changes)
    # Deletions precede insertions. Each live key needs at most 248 branches and a leaf.
    capacity = 249 * max(len(initial), len(after[0]))
    pool = c.create_string_buffer(capacity * lib.rx_slot_size())
    first, last = c.create_string_buffer(32), c.create_string_buffer(32)
    # Both outputs require a complete edit sequence.
    if not lib.rx_edits(pool, capacity, initial, len(initial), edits, *counts, first, last):
        raise ValueError(f"{label}: incremental update failed")
    compare(label + " initial", first, before[1])
    compare(label + " final", last, after[1])
    print(f"{label}  deleted {counts[0]}, replaced {counts[1]}, inserted {counts[2]}")
    return counts


def main():
    """Run only the pinned genesis by default. Keep the larger panel explicit."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="local vector directory containing traces/")
    parser.add_argument("--traces", action="store_true", help="also check step 20 in all eight tiny families")
    parser.add_argument("--legacy", action="store_true", help="also check historical projected keys")
    args = parser.parse_args()
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build) as temp:
        lib = compile_bridge(Path(temp))
        genesis = snapshot(load_file(args.root, GENESIS)["state"])
        rebuild(lib, GENESIS, genesis)
        snapshots = 1
        # Keep the multi-family sweep separate from the small genesis check.
        if args.traces:
            # Use only checksum-pinned steps, ignoring unrelated local files.
            for name in FILES:
                # Genesis has one state and legacy cases have no trace fields.
                if name in (GENESIS, LEGACY):
                    continue
                trace = load_file(args.root, name)
                before = snapshot(trace["pre_state"])
                after = snapshot(trace["post_state"])
                rebuild(lib, name + " pre", before)
                rebuild(lib, name + " post", after)
                replay(lib, name, before, after)
                snapshots += 2
        print(f"Tiny raw trie checks passed at {REVISION} ({snapshots} snapshots)")
        # Report older projected-key fixtures separately from trace coverage.
        if args.legacy:
            cases = load_file(args.root, LEGACY)
            # Keep the original case number for mismatch diagnostics.
            for index, case in enumerate(cases):
                rebuild(lib, f"legacy {index}", legacy_snapshot(case))
            print(f"Legacy projected-key regressions passed ({len(cases)} cases)")


# Allow the offline tests to import the adapter without compiling it.
if __name__ == "__main__":
    main()
