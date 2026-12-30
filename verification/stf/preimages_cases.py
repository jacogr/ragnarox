#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify isolated preimage transitions with pinned binary and JSON projections."""

import argparse
import ctypes as c
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile

import preimages
import roundtrip
import verify

CASES = ("preimage_needed-1", "preimage_needed-2", "preimage_not_needed-1", "preimage_not_needed-2",
         "preimages_max_count-1", "preimages_order_check-1", "preimages_order_check-2",
         "preimages_order_check-3", "preimages_order_check-4")
PINS = {
    "tiny": "e4c25a4ae174c490a78d01dcccbae133489994d9c3e94c29944314c54fe999c5",
    "full": "5d5de81a030f3589fbed4076fadc43f404a4b7778e0785a94d9e8209e30390c3",
}
ERRORS = {"preimage_unneeded": 0, "preimages_not_sorted_unique": 1, "preimages_too_big": 2}
FIELDS = ("provided_count", "provided_size", "refinement_count", "refinement_gas_used", "imports",
          "extrinsic_count", "extrinsic_size", "exports", "accumulate_count", "accumulate_transfer_count",
          "accumulate_gas_used")


def fixtures(root, profile):
    """Authenticate all eighteen files before parsing any fields."""
    paths = [f"stf/preimages/{profile}/{name}" for name in CASES]
    files = {path + ext: (root / (path + ext)).read_bytes() for path in paths for ext in (".bin", ".json")}
    manifest = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Bind the original payloads to their profile and file names.
    if hashlib.sha256(manifest.encode()).hexdigest() != PINS[profile]:
        raise ValueError(f"{profile}: expected unchanged fixtures at {verify.REVISION}")
    # Reuse the authenticated data without reopening files.
    for path in paths:
        yield path, files[path + ".bin"], json.loads(files[path + ".json"])


def natural(n):
    """Encode the general natural prefix and low-order bytes independently."""
    width = min(8, max(0, (n.bit_length() - 1) // 7))
    return bytes([256 - (256 >> width) + (n >> (8 * width))]) + n.to_bytes(8, "little")[:width]


def u32(n):
    """Encode service, length and slot fields in four octets."""
    return n.to_bytes(4, "little")


def blob(value):
    """Recover the logical data bytes without their length prefix."""
    return bytes.fromhex(value.removeprefix("0x"))


def variable(data):
    """Frame one variable byte sequence."""
    return natural(len(data)) + data


def statistics(items):
    """Encode all eleven fields so unrelated counters cannot change silently."""
    return natural(len(items)) + b"".join(
        u32(item["id"]) + b"".join(natural(item["record"][field]) for field in FIELDS) for item in items)


def state(source):
    """Reconstruct original account framing and its unique serialized service rows."""
    accounts = source["accounts"]
    wire = bytearray(natural(len(accounts)))
    rows = {}
    # Isolated fixtures supply just the relevant fields of each service.
    for account in accounts:
        service = u32(account["id"])
        key = bytearray(31)
        key[0] = 255
        key[1:8:2] = service
        # The account sentinel denotes existence without inventing account fields.
        if bytes(key) in rows:
            raise ValueError("duplicate account")
        rows[bytes(key)] = b""
        blobs = account["data"]["preimage_blobs"]
        wire.extend(service + natural(len(blobs)))
        # Retain exact blob bytes under the supplied preimage hash.
        for item in blobs:
            digest = verify.octets(item["hash"], 32)
            data = blob(item["blob"])
            wire.extend(digest + variable(data))
            record = roundtrip.record_key(service, 0xfffffffe, digest)
            # Refuse a duplicate or a hash inconsistent with its content.
            if record in rows or hashlib.blake2b(data, digest_size=32).digest() != digest:
                raise ValueError("invalid blob record")
            rows[record] = data
        requests = account["data"]["preimage_requests"]
        wire.extend(natural(len(requests)))
        # The length discriminator distinguishes requests for the same hash.
        for item in requests:
            digest = verify.octets(item["key"]["hash"], 32)
            length = item["key"]["length"]
            times = item["value"]
            record = roundtrip.record_key(service, length, digest)
            # Keep request histories within the state codec bound.
            if record in rows or len(times) > 3 or length >= 0xfffffffe:
                raise ValueError("invalid request record")
            rows[record] = natural(len(times)) + b"".join(map(u32, times))
            wire.extend(digest + u32(length) + rows[record])
    stats = statistics(source["statistics"])
    return bytes(wire) + stats, rows, stats


def frame(raw, source):
    """Compare every byte, including the outcome tag and exact end of input."""
    values = source["input"]["preimages"]
    prefix = natural(len(values)) + b"".join(
        u32(item["requester"]) + variable(blob(item["blob"])) for item in values) + u32(source["input"]["slot"])
    before, prior, old_stats = state(source["pre_state"])
    after, target, stats = state(source["post_state"])
    outcome = source["output"]
    code = -1 if outcome == {"ok": None} else ERRORS[outcome["err"]]
    result = b"\x00" if code == -1 else bytes([1, code])
    # This isolated schema starts with empty statistics for every case.
    if old_stats != b"\x00" or raw != prefix + before + result + after:
        raise ValueError("fixture framing mismatch")
    # Rejections must preserve the original accounts and statistics byte-for-byte.
    if code != -1 and before != after:
        raise ValueError("rejected fixture changed state")
    return raw[:len(prefix)], prior, code, target, stats


def native(out):
    """Compile the isolated projection with the shared service accounting code."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs"]
    lib = verify.build_library(out, Path(__file__).with_suffix(".xlls"), imports)
    lib.rx_cases_size.restype = c.c_uint64
    # The input retains bytes and the output uses explicit lengths.
    if not lib.rx_cases_size() == c.sizeof(preimages.Record) == c.sizeof(verify.Entry):
        raise ValueError("state record ABI mismatch")
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_cases.argtypes = [ptr, size, ptr, size, ptr, size, ptr, ptr, size, ptr]
    lib.rx_cases.restype = c.c_bool
    return lib


def run(lib, wire, prior):
    """Keep live input bytes and check untouched destinations after rejection."""
    rows = verify.array(prior.items())
    capacity = len(rows) + 256
    result = (preimages.Record * capacity)()
    c.memmove(result, rows, c.sizeof(rows))
    old = bytes(result)
    time = c.create_string_buffer(5)
    # Allow a maximal natural count and eleven maximal counters per service.
    stats = c.create_string_buffer(9 + 256 * (4 + 11 * 9))
    status = (c.c_int64 * 3)()
    # Infrastructure errors cannot satisfy an expected protocol rejection.
    if not lib.rx_cases(rows, len(rows), wire, len(wire), result, capacity, time, stats, len(stats), status):
        raise ValueError("invalid input framing or insufficient storage")
    code, length, size = status
    # Check all output regions before interpreting the returned byte views.
    if not 0 <= length <= capacity or not 1 <= size <= len(stats):
        raise ValueError("invalid result counts")
    # The destination starts as a copy of the input and empty statistics.
    if code != -1 and (bytes(result) != old or any(time.raw) or any(stats.raw)):
        raise ValueError("rejection modified output")
    actual = {bytes(row.key): c.string_at(row.data, row.length) for row in result[:length]}
    # Never collapse repeated keys into a passing dictionary.
    if len(actual) != length:
        raise ValueError("duplicate output record")
    return code, actual, stats.raw[:size]


def isolated(lib, root, profile):
    """Require the exact outcome, all account records and all service statistics."""
    counts = Counter()
    # Retain the first failed fixture and the type of discrepancy.
    for path, raw, source in fixtures(root, profile):
        try:
            wire, prior, expected, target, stats = frame(raw, source)
            code, rows, counters = run(lib, wire, prior)
            # Errors are fixture labels rather than protocol error codes.
            if code != expected:
                raise ValueError(f"expected outcome {expected}, got {code}")
            # Include unrelated records in the account comparison.
            if rows != target:
                raise ValueError("account projection mismatch")
            # All eleven counters must serialize exactly.
            if counters != stats:
                raise ValueError("service statistics mismatch")
            counts["accepted" if code == -1 else "rejected"] += 1
        # Include the upstream name in every failure.
        except (KeyError, ValueError) as exc:
            raise ValueError(f"{path}: {exc}") from exc
    return counts


def main():
    """Report each profile independently at the authenticated revision."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        lib = native(Path(tmp))
        # Both profiles share the submission limits and service projection.
        for profile in PINS:
            print(f"{verify.REVISION} {profile}: {dict(isolated(lib, args.root, profile))}")


# Keep the fixture functions importable for generated tests.
if __name__ == "__main__":
    main()
