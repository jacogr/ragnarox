# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generate six public Tiny configurations for the opt-in native node."""

import argparse
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(1, str(ROOT / "verification/network"))
from reportbranch import digest, genesis


def field(value):
    """Prefix a bounded fixture field with its GP natural length."""
    n = len(value)
    width = max(0, (n.bit_length() - 1) // 7)
    prefix = 256 - (256 >> width) + (n >> (8 * width))
    return bytes([prefix]) + n.to_bytes(8, "little")[:width] + value


def anchor():
    """Serialize the existing public report branch genesis as a canonical RXB1."""
    header, rows = genesis(6)
    record = (b"RXB1" + struct.pack("<II", 2, 12) + digest(header) + header[32:64]
              + field(header) + field(b"") * 2 + struct.pack("<Q", len(rows))
              + b"".join(k + field(v) for k, v in sorted(rows.items())))
    return record + digest(record)


def main():
    """Each position receives the same genesis and its own public identity index."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    record = anchor()
    args.output.mkdir(parents=True, exist_ok=True)
    # Never overwrite an existing node configuration.
    for index in range(6):
        with (args.output / f"{index}.rxn").open("xb") as out:
            out.write(b"RXN1" + bytes([index]) + record)
    print("Tiny genesis", record[12:44].hex(), "root", record[44:76].hex())


# Fixture generation is always explicit.
if __name__ == "__main__":
    main()
