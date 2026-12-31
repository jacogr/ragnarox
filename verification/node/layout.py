# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Write an explicit public Tiny IPv6 loopback profile for six nodes."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys

from lifecycle import ROOT


def encode(ports):
    """Use the exact six canonical public test records in validator order."""
    # No omitted or repeated port can select an ephemeral listener.
    if len(ports) != 12 or len(set(ports)) != 12 or not all(1024 <= p <= 65535 for p in ports):
        raise ValueError("expected twelve distinct unprivileged ports")
    keys = subprocess.check_output([
        sys.executable, "-B", ROOT / "verification/network/identities.py", *map(str, range(6))
    ])
    return b"RXL1" + struct.pack("<12H", *ports) + keys


def main():
    """Choose twelve consecutive ports starting at the requested base."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("first", type=int)
    args = parser.parse_args()
    payload = encode(range(args.first, args.first + 12))
    with args.output.open("xb") as out:
        out.write(payload)


# Generation is an explicit offline test operation.
if __name__ == "__main__":
    main()
