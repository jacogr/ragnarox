#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify tiny blocks against pinned trace bytes, JSON state framing and header links."""

import argparse
from collections import Counter
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile

import examples
import sweep
import verify

# SHA-256 of checksum lines sorted by path for each corresponding binary family.
BINARY = {
    "fallback": "af65e8c72772dcf4f95c6c7d47edf77734019f39169b3bab6c19ff8f22755e65",
    "fuzzy": "775120205f24151194bd035f2c6367ab72aafb2d8b7365b816dad9e9130fede6",
    "fuzzy_light": "53df49a5a708382b9bbc0e0087fad8be467f1a07742403b9434e68d855f5a5b2",
    "preimages": "128713db0a998beb227c9d74404dd323fad1f6b29431cf0de4acf0af85b44eb5",
    "preimages_light": "37df1bd6f73f8608a5ea488ac1fcfaf585acfb4e012d0ff1f757c7d70a46c558",
    "safrole": "b2ea52995b598b5936714fa9298f25f12ea57206d01577343ac2de3d00e57090",
    "storage": "642a6c04d54e3035795ab5cc9be4ea1f0d173f3beb5cc97ae4f19dbe609c8764",
    "storage_light": "503cf62f7fec53db11700241eddf15bc5ac049042a32a69226d3b1b49be90b73",
}


def natural(value):
    """Independently encode Appendix C lengths for the supplied RawState."""
    width = min(8, max(0, (value.bit_length() - 1) // 7))
    prefix = 256 - (256 >> width) + (value >> (8 * width))
    return bytes([prefix]) + value.to_bytes(8, "little")[:width]


def raw_state(state):
    """Retain JSON key order, roots and the complete unmodified state values."""
    entries, root = verify.snapshot(state)
    return root + natural(len(entries)) + b"".join(
        key + natural(len(value)) + value for key, value in entries.items()
    )


def frame(data, source, first):
    """Carve out the header or block using only independent state bytes."""
    before = b"" if first else raw_state(source["pre_state"])
    after = raw_state(source["state" if first else "post_state"])
    # Both state spans must be present in full without overlap or trailing data.
    if len(data) <= len(before) + len(after) or not data.startswith(before) or not data.endswith(after):
        raise ValueError("state framing mismatch")
    return data[len(before):-len(after)], before[:32], after[:32]


def signed_hash(lib, block, header):
    """Check the complete supplied signed header length and both hash implementations."""
    count = len(header["offenders_mark"])
    size = 296 + len(natural(count)) + 32 * count
    # The epoch mark includes two entropy fields and a variable validator list.
    if header["epoch_mark"] is not None:
        validators = len(header["epoch_mark"]["validators"])
        size += 64 + len(natural(validators)) + 64 * validators
    # Tiny winning ticket marks use a fixed epoch of twelve entries.
    if header["tickets_mark"] is not None:
        size += 33 * 12
    result = c.create_string_buffer(32)
    # Verify both the independently located seal and the decoder's actual end.
    if block[size-96:size] != verify.octets(header["seal"], 96) or lib.rx_header(block, len(block), result) != size:
        raise ValueError("signed header boundary mismatch")
    expected = hashlib.blake2b(block[:size], digest_size=32).digest()
    # Hash original bytes including the seal, before any reconstruction.
    if result.raw != expected:
        raise ValueError("signed header digest mismatch")
    return expected


def authenticate(root, family):
    """Pin JSON through the state verifier and binary files through a separate manifest."""
    steps, expected = sweep.FAMILIES[family]
    checks = sweep.manifest(root, family, steps, expected)
    names = [name.removesuffix(".json") + ".bin" for name in checks]
    binary = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}
    lines = "".join(f"{binary[name]}  {name}\n" for name in sorted(names))
    # A missing or replaced step must fail before any native calls.
    if hashlib.sha256(lines.encode()).hexdigest() != BINARY[family]:
        raise ValueError(f"{family}: binary manifest mismatch at {examples.REVISION}")
    return checks, binary


def checked(root, name, digest):
    """Catch local changes between family authentication and step processing."""
    data = (root / name).read_bytes()
    # Do not parse a file changed after the preflight.
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{name}: file changed after preflight")
    return data


def check_links(counts, path, block, parent, pre, previous_root):
    """Count link failures independently of the block round trip."""
    # Keep link and root failures visible even when the block round trip succeeds.
    for field, actual, expected in (("parents", block[:32], parent),
                                    ("prior_roots", block[32:64], pre),
                                    ("state_links", pre, previous_root)):
        # Check supplied bytes independently of any re-encoding.
        if actual == expected:
            counts[field] += 1
        # Record each mismatch and continue with the other comparisons.
        else:
            counts["gaps"] += 1
            print(f"{path}: {field} got {actual.hex()}, expected {expected.hex()}")


def family_counts(lib, root, family):
    """Start a distinct chain at each supplied genesis and count checks independently."""
    checks, binary = authenticate(root, family)
    counts = Counter(gaps=0)
    parent = previous_root = None
    # Authenticate the whole family, then explicitly visit genesis and each numeric step.
    for index in range(sweep.FAMILIES[family][0] + 1):
        stem = "genesis" if index == 0 else f"{index:08}"
        name = f"traces/{family}/{stem}.json"
        path = name.removesuffix(".json") + ".bin"
        source = json.loads(checked(root, name, checks[name]))
        raw = checked(root, path, binary[path])
        first = index == 0
        # Compare original framing and signed bytes before the round trip.
        try:
            block, pre, post = frame(raw, source, first)
            header = source["header"] if first else source["block"]["header"]
            digest = signed_hash(lib, block, header)
            counts["signed_hashes"] += 1
            examples.roundtrip(lib, path, 1 if first else 0, False, block)
        # Identify the source step for framing, digest and native failures.
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        # Genesis is only a signed header. Its state starts the next step.
        if first:
            counts["genesis"] += 1
        # Only numbered blocks link to a predecessor.
        else:
            counts["blocks"] += 1
            check_links(counts, path, block, parent, pre, previous_root)
        parent, previous_root = digest, post
    return counts


def main():
    """Report each family separately and fail the run on any gap."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    # Reject drift in the shared JSON corpus before any family could be omitted.
    if verify.REVISION != examples.REVISION or BINARY.keys() != sweep.FAMILIES.keys():
        raise ValueError("trace manifest families or revisions differ")
    totals = Counter()
    with tempfile.TemporaryDirectory(dir=examples.ROOT / "build") as tmp:
        lib = examples.compile_bridge(Path(tmp))
        # Never bridge parent links between unrelated families.
        for family in sweep.FAMILIES:
            counts = family_counts(lib, args.root, family)
            print(f"{family}: {dict(counts)}")
            totals.update(counts)
    print(f"total: {dict(totals)}")
    # Fail after reporting every link mismatch.
    if totals["gaps"]:
        raise SystemExit(1)


# Keep the framing helpers importable for offline negative tests.
if __name__ == "__main__":
    main()
