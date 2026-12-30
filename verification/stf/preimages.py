#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check prior admission and conditional record predictions on signed tiny blocks."""

import argparse
from collections import Counter
import ctypes as c
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / "verification"
sys.path.insert(0, str(BASE / "codec"))
sys.path.insert(0, str(BASE / "state"))
import roundtrip
import traces
import verify
import sweep


class Record(c.Structure):
    """Use raw pointers on output so embedded zero bytes cannot truncate values."""

    _fields_ = [("key", c.c_uint8 * 31), ("data", c.c_void_p), ("length", c.c_uint64)]


def native(out):
    """Build the transition bridge and check the host record stride."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs"]
    lib = verify.build_library(out, HERE / "preimages.xlls", imports)
    lib.rx_record_size.restype = c.c_uint64
    # The input array retains Python bytes and the output uses explicit lengths.
    if not lib.rx_record_size() == c.sizeof(Record) == c.sizeof(verify.Entry):
        raise ValueError("state record ABI mismatch")
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_preimages.argtypes = [ptr, size, ptr, size, ptr, size, ptr]
    lib.rx_preimages.restype = c.c_int64
    return lib


def transition(lib, prior, block):
    """Check prior admission and predict changes assuming requests survive transfers."""
    rows = verify.array(prior.items())
    capacity = len(rows) + 256
    result = (Record * capacity)()
    time = c.create_string_buffer(5)
    count = lib.rx_preimages(rows, len(rows), block, len(block), result, capacity, time)
    # A framing failure is distinct from an absent prior request.
    if count == -1:
        raise ValueError("invalid or oversized signed block")
    # The native path must re-admit the identical projection at integration.
    if not 0 <= count <= 256:
        raise ValueError("prior admission or conditional integration failed")
    changes = {}
    # Copy values while all three borrowed buffers are live.
    for index in range(len(rows) + count):
        entry = result[index]
        key = bytes(entry.key)
        value = c.string_at(entry.data, entry.length)
        # Missing keys differ from present empty values.
        if prior.get(key) != value:
            changes[key] = value
    # Each admitted submission creates one blob and updates one request.
    if len(changes) != 2 * count:
        raise ValueError("unexpected number of changed records")
    return changes, count


def prediction(prior, block):
    """Independently derive account and record keys using the signed block's JSON."""
    changes = {}
    slot = block["header"]["slot"].to_bytes(4, "little")
    # These source fields are independent of the posterior account rows.
    for item in block["extrinsic"]["preimages"]:
        service = item["requester"].to_bytes(4, "little")
        blob = bytes.fromhex(item["blob"].removeprefix("0x"))
        digest = hashlib.blake2b(blob, digest_size=32).digest()
        account = bytearray(31)
        account[0] = 255
        account[1:8:2] = service
        request = roundtrip.record_key(service, len(blob), digest)
        key = roundtrip.record_key(service, 0xfffffffe, digest)
        # Only the prior snapshot determines admissibility.
        if bytes(account) not in prior or prior.get(request) != b"\x00" or key in prior:
            raise ValueError("missing prior service or pending request")
        changes[request] = b"\x01" + slot
        changes[key] = blob
    return changes


def family_counts(lib, trie, root, family):
    """Record missing intermediate inputs separately from conditional comparisons."""
    checks, binary = traces.authenticate(root, family)
    counts = Counter(blocks=0, affected=0, submissions=0, conditional_rows=0,
                     conditional_roots=0, unobservable_submissions=0, mismatches=0)
    # Genesis has no extrinsic. Check every numbered step independently.
    for number in range(1, sweep.FAMILIES[family][0] + 1):
        path = f"traces/{family}/{number:08}"
        name, wire = path + ".json", path + ".bin"
        source = json.loads(traces.checked(root, name, checks[name]))
        raw = traces.checked(root, wire, binary[wire])
        try:
            block, _, _ = traces.frame(raw, source, False)
            prior, _ = verify.snapshot(source["pre_state"])
            changes, count = transition(lib, prior, block)
            # Match both the item count and independent hash derivation.
            if count != len(source["block"]["extrinsic"]["preimages"]) or changes != prediction(prior, source["block"]):
                raise ValueError("native and JSON predictions differ")
            counts.update(blocks=1, submissions=count, unobservable_submissions=count)
            # Empty batches exercise admission without any substituted rows.
            if not count:
                continue
            post, expected = verify.snapshot(source["post_state"])
            counts["affected"] += 1
            # A mismatch cannot establish that a transfer deleted a request.
            if any(post.get(key) != value for key, value in changes.items()):
                counts["mismatches"] += 1
                print(f"{path}: conditional prediction differs from posterior records")
                continue
            verify.rebuild(trie, path, (post | changes, expected), verbose=False)
            counts.update(conditional_rows=len(changes), conditional_roots=1)
        # Keep the first direct failure tied to its source block.
        except (ValueError, KeyError) as exc:
            raise ValueError(f"{path}: {exc}") from exc
    return counts


def main():
    """Run the pinned trace comparison separately from ordinary checks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    totals = Counter()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        lib = native(Path(tmp))
        directory = Path(tmp) / "trie"
        directory.mkdir()
        trie = verify.compile_bridge(directory)
        # Count every family even when no preimages were submitted.
        for family in sweep.FAMILIES:
            counts = family_counts(lib, trie, args.root, family)
            totals.update(counts)
            print(f"{family}: {dict(counts)}", flush=True)
    print(f"{verify.REVISION}: {dict(totals)}, post-transfer accounts unavailable")
    # Pin complete replay and fail visibly on changed conditional evidence.
    if totals["blocks"] != 1000 or totals["mismatches"]:
        raise ValueError("incomplete replay or conditional mismatch")


# The shared runner imports native and transition without launching a sweep.
if __name__ == "__main__":
    main()
