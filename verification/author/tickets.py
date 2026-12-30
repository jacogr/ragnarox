# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Issue tickets for public test keys through the locked external prover."""

import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / x) for x in ("audit", "crypto")]
from fixture import prover, proof
from bandercheck import View, views, pinned, bander, verify


def issue(root, n, seed, requests):
    """Reuse the profile setup and prover key across the requested positions."""
    srs = pinned(root / "stf/safrole/zcash-srs-2-11-uncompressed.bin", bander.SRS)
    batch = b"".join(index.to_bytes(2, "little") + bytes([entry]) for index, entry in requests)
    data = subprocess.check_output([prover(), str(n), "ring"], input=srs + seed + batch)
    # Each record carries the public submission and the independent output.
    if len(data) != 144 + len(requests) * 817:
        raise ValueError("unexpected ticket response length")
    return data[:144], [(data[i:i + 785], data[i + 785:i + 817]) for i in range(144, len(data), 817)]


def inputs(root, n):
    """The first posterior submission seed is the second prior entropy hash."""
    keys = subprocess.check_output([prover(), str(n)])
    entropy = b"".join(bytes([i]) * 32 for i in range(1, 5))
    seed = entropy[32:64]
    ring, records = issue(root, n, seed, [(0, 0), (0, 1), (1, 0)])
    thin, output = proof(0, b"jam_ticket_seal" + seed + bytes(1))
    # Thin and ring outputs for the same key and domain must agree.
    if output != records[0][1]:
        raise ValueError("local identifier mismatch")
    expected = b"".join(item for item, _ in sorted(records[:2], key=lambda row: row[1]))
    fields = [keys, entropy, ring, records[0][0][1:], thin, output, records[1][0][1:], expected]
    return fields + [records[2][0][1:]]


def main():
    """Generate proofs only once, then check both native builds."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    root = parser.parse_args().root
    fixtures = {n: inputs(root, n) for n in (6, 1023)}
    imports = [x for path in ("author", "stf", "types", "codecs", "lib/crypto")
               for x in ("-I", f"rx-{Path(path).name}={path}")]
    # Compile and load each native verifier independently.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = verify.build_library(Path(directory), HERE / "checktickets.xlls", imports,
                                       level=level, libraries=(bander.build(),))
            fn = lib.rx_tickets
            fn.argtypes = [c.c_uint64, c.POINTER(View)]
            fn.restype = c.c_bool
            # Recreate each ring from the public key order at the epoch boundary.
            for n, fields in fixtures.items():
                bander.initialize(lib, root, n)
                # The two distinct submissions must survive duplicate filtering.
                if not fn(n, views(*fields)):
                    raise ValueError("valid issuance failed")
                # Check proof widths, local binding, peer verification and live seed.
                for index, bad in [(8, fields[3]), (3, fields[3][:-1]), (4, bytes(96)),
                                   (6, bytes(784)), (1, bytes(128))]:
                    changed = fields.copy()
                    changed[index] = bad
                    # Keep every other field fixed for each negative case.
                    if fn(n, views(*changed)):
                        raise ValueError(f"accepted altered field {index}")
                print(level, n, "ticket issuance and collection passed")


# Keep provider initialization explicit.
if __name__ == "__main__":
    main()
