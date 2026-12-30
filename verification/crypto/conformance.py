#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare native public verification with the pinned Zebra oracle offline."""

import argparse
import ctypes as c
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification" / "trie"))
import verify

RFC = "ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3"


def hex_lines(text):
    """Keep only hex data lines across RFC page breaks."""
    return bytes.fromhex("".join(re.findall(r"^   ([a-f0-9]+)$", text, re.M)))


def examples(path):
    """Read only the public fields in RFC 8032 section 7.1."""
    data = path.read_bytes()
    # Guard the page layout and the source of the expected results.
    if hashlib.sha256(data).hexdigest() != RFC:
        raise ValueError("unexpected rfc8032.txt digest")
    section = data.decode().split("7.1.  Test Vectors for Ed25519\n")[1].split("7.2.  Test Vectors")[0]
    rows = []
    # The long vector runs across two page boundaries.
    for block in section.split("-----TEST ")[1:]:
        public = block.split("PUBLIC KEY:")[1]
        key, rest = public.split("MESSAGE (length ")
        message, signature = rest.split("SIGNATURE:")
        rows.append((hex_lines(key), hex_lines(signature), hex_lines(message)))
    # Require all five plain Ed25519 examples and no ctx or ph examples.
    if [(len(k), len(s), len(m)) for k, s, m in rows] != [(32, 64, n) for n in (0, 1, 2, 1023, 64)]:
        raise ValueError("wrong RFC 8032 inventory")
    return rows


def zebra(oracle):
    """Reproduce the 14 by 14 matrix in Zebra 4.1.0 tests/small_order.rs."""
    raw = subprocess.check_output([oracle, "points"])
    # The oracle emits eight canonical encodings, each 32 bytes long.
    if len(raw) != 256:
        raise ValueError("wrong number of point encodings")
    points = [raw[i:i + 32] for i in range(0, 256, 32)]
    sign = 1 << 255
    p = sign - 19
    # First six noncanonical encodings from tests/util/mod.rs.
    points.extend(v.to_bytes(32, "little") for v in (sign + 1, sign + p - 1, p, sign + p, p + 1, sign + p + 1))
    # No canonical and noncanonical encodings should coincide.
    if len(set(points)) != 14:
        raise ValueError("duplicate matrix input")
    return [(a, r + bytes(32), b"Zcash") for a in points for r in points]


def negatives(rfc):
    """Check length guards and binding to all three inputs."""
    rows = []
    # Alter one field at a time in each published example.
    for k, s, m in rfc:
        rows.extend([(k[:-1], s, m), (k + b"x", s, m), (k, s[:-1], m), (k, s + b"x", m),
                     (k, s, m + b"x"), (k, s[:32] + bytes([255]) * 32, m),
                     (k, s[:63] + bytes([s[63] ^ 1]), m), (k, bytes([2]) + bytes(31) + s[32:], m),
                     (bytes([2]) + bytes(31), s, m)])
    return rows


def native(out, level):
    """Build the same bridge with both optimization settings."""
    folder = out / level
    folder.mkdir()
    fn = verify.build_library(folder, HERE / "bridge.xlls", ["-I", "rx-crypto=lib/crypto"],
                              level=level).rx_ed25519
    fn.argtypes = [c.c_void_p, c.c_uint64] * 3
    fn.restype = c.c_bool
    return fn


def main():
    """Require each public answer independently of any agreement between implementations."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rfc", type=Path)
    parser.add_argument("oracle", type=Path)
    args = parser.parse_args()
    rfc = examples(args.rfc)
    matrix = zebra(args.oracle)
    bad = negatives(rfc)
    rows = rfc + matrix + bad
    expected = bytes([1]) * (len(rfc) + len(matrix)) + bytes(len(bad))
    data = b"".join(len(v).to_bytes(4, "little") + v for row in rows for v in row)
    # A missing or extra result is also a mismatch.
    if subprocess.check_output([args.oracle], input=data) != expected:
        raise ValueError("Zebra verdicts differ from expected answers")
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        # Keep distinct library paths so the loader cannot reuse the first image.
        for level in ("-O0", "-O3"):
            fn = native(Path(directory), level)
            # Every row is passed as raw bytes with explicit lengths.
            for i, (k, s, m) in enumerate(rows):
                # Stop at the first discrepancy and name its reproducible position.
                if fn(k, len(k), s, len(s), m, len(m)) != expected[i]:
                    raise ValueError(f"{level} mismatch at row {i}")
            print(f"{level} RFC {len(rfc)}, ZIP 215 {len(matrix)}, rejection {len(bad)} matched")


# Keep imports free of compilation and external processes.
if __name__ == "__main__":
    main()
