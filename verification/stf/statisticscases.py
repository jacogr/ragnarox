#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify isolated validator counters given the fixture's posterior active keys."""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "verification/codec"))
from traces import natural
from verify import REVISION, ROOT, build_library, octets

CASES = ("stats_epoch_change_with_set_resize-1", "stats_with_empty_extrinsic-1",
         "stats_with_epoch_change-1", "stats_with_some_extrinsic-1")
FIELDS = ("blocks", "tickets", "pre_images", "pre_images_size", "guarantees", "assurances")
PINS = {
    "tiny": "1da5a185e5bbafb1d765e743a1f79948dc0d5625f20c61c4032feb6a945c939a",
    "full": "9bc85fe6f08bea9dcf9031cfb377c5353e0ee4c1530d21846b3cc198860db428",
}


def fixtures(root, profile):
    """Authenticate all original JSON and binary pairs before parsing."""
    base = f"stf/statistics/{profile}"
    files = {f"{base}/{case}.{ext}": (root / base / f"{case}.{ext}").read_bytes()
             for case in CASES for ext in ("json", "bin")}
    lines = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Bind filenames, profiles and exact bytes together.
    if hashlib.sha256(lines.encode()).hexdigest() != PINS[profile]:
        raise ValueError(f"{base}: expected unchanged files at {REVISION}")
    # Reuse the same buffers after checking the manifest.
    for case in CASES:
        path = f"{base}/{case}"
        yield path, files[path + ".bin"], json.loads(files[path + ".json"])


def rows(state):
    """Encode the two independently counted validator sequences in wire order."""
    data = bytearray()
    # Counts can differ across an epoch boundary.
    for name in ("vals_curr_stats", "vals_last_stats"):
        data.extend(natural(len(state[name])))
        # Encode all six counters without depending on JSON object order.
        for record in state[name]:
            data.extend(b"".join(natural(record[field]) for field in FIELDS))
    return bytes(data)


def context(state):
    """Check the supplied prior slot and complete posterior validator tuples."""
    keys = state["curr_validators"]
    fields = (("bandersnatch", 32), ("ed25519", 32), ("bls", 144), ("metadata", 128))
    return state["slot"].to_bytes(4, "little") + natural(len(keys)) + b"".join(
        octets(key[name], width) for key in keys for name, width in fields
    )


def prefix(source, full):
    """Independently frame the pinned projection, including its dummy reports."""
    xt = source["extrinsic"]
    data = bytearray(source["slot"].to_bytes(4, "little") + source["author_index"].to_bytes(2, "little"))
    data.extend(natural(len(xt["tickets"])))
    # Each entry carries a one-byte attempt and its 784-byte proof.
    for item in xt["tickets"]:
        data.extend(bytes([item["attempt"]]) + octets(item["signature"], 784))
    data.extend(natural(len(xt["preimages"])))
    # Include the service and length on the wire, though only payloads count.
    for item in xt["preimages"]:
        blob = octets(item["blob"])
        data.extend(item["requester"].to_bytes(4, "little") + natural(len(blob)) + blob)
    data.extend(natural(len(xt["guarantees"])))
    # Every pinned placeholder has one zero digest and zero erasure shards.
    for item in xt["guarantees"]:
        data.extend(bytes(309) + b"\x01" + bytes(83))
        data.extend(item["slot"].to_bytes(4, "little") + natural(len(item["signatures"])))
        # Retain all signer indices, including repeated reporters.
        for signer in item["signatures"]:
            data.extend(signer["validator_index"].to_bytes(2, "little") + octets(signer["signature"], 64))
    data.extend(natural(len(xt["assurances"])))
    # Bitmap width comes from the authenticated profile.
    for item in xt["assurances"]:
        data.extend(octets(item["bitfield"], 43 if full else 1))
        data.extend(item["validator_index"].to_bytes(2, "little") + octets(item["signature"], 64))
    # The pinned statistics subset has no dispute records.
    if any(xt["disputes"].values()):
        raise ValueError("unexpected statistics dispute")
    return bytes(data) + bytes(3)


def spans(raw, source, full):
    """Return original binary fields after independent envelope and EOF checks."""
    before, after = source["pre_state"], source["post_state"]
    data, prior, keys, expected = prefix(source["input"], full), rows(before), context(before), rows(after)
    # Both supplied context fields remain unchanged and output is NULL.
    if source["output"] is not None or context(after) != keys:
        raise ValueError("unexpected context or output")
    # Require exact source spans, including the end of the posterior validator set.
    if raw != data + prior + keys + expected + keys:
        raise ValueError("statistics envelope disagrees with JSON framing")
    a = len(data)
    b = a + len(prior)
    end = b + len(keys)
    return raw[:a], raw[a:b], raw[b:end], raw[end:end + len(expected)]


def native(out):
    """Compile the isolated projection with the production statistics implementation."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs"]
    lib = build_library(out, HERE / "statisticscases.xlls", imports)
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_statistics.argtypes = [c.c_bool] + [ptr, size] * 3 + [ptr, ptr, size]
    lib.rx_statistics.restype = size
    return lib


def transition(lib, full, data, prior, keys):
    """Supply idle non-validator fields only to reuse the complete C(13) codec."""
    suffix = bytes((341 if full else 2) * 8 + 1)
    before = prior + suffix
    # Six natural counters per validator, two epochs and at most two count bytes each.
    capacity = 2 * (2 + 1023 * 6 * 9) + len(suffix)
    out, scratch = c.create_string_buffer(capacity), c.create_string_buffer(capacity)
    size = lib.rx_statistics(full, data, len(data), before, len(before), keys, len(keys), out, scratch, capacity)
    # Validate the artificial suffix before excluding it from comparisons.
    if not len(suffix) < size <= capacity or out.raw[size-len(suffix):size] != suffix:
        raise ValueError("invalid isolated input or failed validator update")
    return out.raw[:size-len(suffix)]


def main():
    """Compare computed validator bytes alone, conditional on supplied active keys."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        lib = native(Path(tmp))
        # Keep profile and resize coverage visible.
        for profile in ("tiny", "full"):
            full = profile == "full"
            count = resized = 0
            # No expected bytes enter the native calculation.
            for path, raw, source in fixtures(args.root, profile):
                data, prior, keys, expected = spans(raw, source, full)
                # Compare the exact two counted sequences.
                if transition(lib, full, data, prior, keys) != expected:
                    raise ValueError(f"{path}: validator statistics mismatch")
                count += 1
                resized += len(source["pre_state"]["vals_curr_stats"]) != len(source["pre_state"]["curr_validators"])
            print(f"{profile}: {count} validator pairs, {resized} resizes, given posterior keys")


# Keep the fixture checks available to focused negative tests.
if __name__ == "__main__":
    main()
