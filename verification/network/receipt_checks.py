#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reseal impossible Tiny captures on private copies and check rejection reasons."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from receipts import ROOT, TRACE, checkpoint, manifest, replay, require


def rejected(source, level, name, data, reason):
    """Replace one input and recompute the full manifest to exercise semantic checks."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
        path = Path(temp)
        sums = []
        # Copy only the fixture files checked by the reader, without any node executable.
        for item, original in source.items():
            body = data if item == name else original
            (path / item).parent.mkdir(exist_ok=True)
            (path / item).write_bytes(body)
            sums.append(f"{sha256(body).hexdigest()}  {item}\n")
        (path / "SHA256SUMS").write_text("".join(sums))
        # Neither an unrelated failure nor successful replay is a passing regression.
        try:
            replay(path, level)
        # Match the intended guard after validating every new checksum.
        except ValueError as error:
            require(str(error) == reason, str(error))
            return
        raise ValueError(f"accepted impossible capture: {reason}")


def regressions(path, level):
    """Test checkpoint substitution, late owner restart and inflated judgment lead."""
    # Prove the unmodified capture passes before attributing failures to mutations.
    replay(path, level)
    source = {}
    archives = manifest(path, source)
    rejected(source, level, "stopped/node.sqlite", source["partial/node.sqlite"],
             "initial checkpoint")
    life = json.loads(source["lifecycle.json"])
    # A head need not be sampled between the second receipt and the partial
    # checkpoint. Instead delay the partial launch past an observed advance.
    stopped = checkpoint(archives["stopped"], level)
    stamp = next(t for t, r, *_ in TRACE.iter_unpack(source["5.err"]) if r > stopped)
    late = life.copy()
    late[6] = [5, stamp + 1, stamp + 1]
    rejected(source, level, "lifecycle.json", json.dumps(late).encode(), "before partial launch")
    # Keep both guarantor launches in order while moving them beyond the deliveries.
    for index in (9, 10):
        peer, start, ready = life[index]
        life[index] = [peer, start + 60000, ready + 60000]
    rejected(source, level, "lifecycle.json", json.dumps(life).encode(), "delivery before launch")


# Only alter disposable copies of a stopped capture.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    regressions(args.directory, args.level)
