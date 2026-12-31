#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check point witness persistence, isolation and eviction after fresh opens."""

import argparse
import ctypes as c
import os
from pathlib import Path
import tempfile

from checkpoint import BUILD
from payload import verify


def run(level):
    """Use a private on-disk database and one fresh session per operation."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = verify.build_library(root, Path(__file__).with_suffix(".xlls"), [], level=level)
        lib.rx_light.argtypes = [c.c_int, c.c_bool, c.c_uint64]
        lib.rx_light.restype = c.c_bool
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        # Keep the parent descriptor live through all native phases.
        try:
            # Reopen between creation, eviction and checking the retained gap.
            for step in range(3):
                # Require verified present, absent and unknown responses on reopen.
                if not lib.rx_light(parent, True, step):
                    raise ValueError(f"light step {step} failed")
            db = root / "db"
            before = {p.name: p.read_bytes() for p in db.iterdir()}
            # A full-mode caller cannot use this session or change its files.
            if lib.rx_light(parent, False, 2) or before != {p.name: p.read_bytes() for p in db.iterdir()}:
                raise ValueError("mode isolation failed")
        # Release the parent even on a failed mode check.
        finally:
            os.close(parent)


# Real disk probes are opt-in only.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    run("-O" + parser.parse_args().level)
