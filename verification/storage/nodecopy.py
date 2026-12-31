#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline migration check for a clean native Tiny genesis archive."""

import argparse
from collections import defaultdict
import ctypes as c
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from admission import BUILD, PROFILE, bridge, opened


def check(lib, binary, configs, runtime):
    """Use the standalone executable for initialization and linked APIs for audit."""
    node = runtime / "ragnarox"
    shutil.copy(binary, node)
    config = runtime / "0.rxn"
    shutil.copyfile(configs / config.name, config)
    own, other = config.read_bytes(), (configs / "1.rxn").read_bytes()
    source = runtime / "original"
    source.mkdir(mode=0o700)
    db = source / "node.sqlite"
    path = bytes(db) + bytes(1)
    identity = os.urandom(32) + own[17:49] + PROFILE + bytes(1)
    # The executable receives no toolchain path, repository or helper.
    subprocess.run([node, "init", source, config], cwd=runtime, env={"PATH": ""}, check=True, timeout=10)
    before = db.read_bytes()
    candidate = runtime / "candidate"
    candidate.mkdir(mode=0o700)
    lock = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
    # Hold the node's directory lock until both recovery checks finish.
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        parent = os.open(candidate, os.O_RDONLY | os.O_DIRECTORY)
        # Keep the new database separate from the authoritative node.
        try:
            # A different public position has the same genesis but the wrong binding.
            if lib.rx_node_copy(path, len(path), other, len(other), parent, identity) or any(candidate.iterdir()):
                raise ValueError("wrong identity admitted")
            # Validate the same SQLite archive again before copying all six rows.
            if not lib.rx_node_copy(path, len(path), own, len(own), parent, identity):
                raise ValueError("node copy failed")
        # Close only after the offline copy has released its destination lock.
        finally:
            os.close(parent)
        with opened(lib, True, False, candidate, identity, [], defaultdict(list), space=(16, 131072)) as run:
            # Reuse the node's existing recovery checks against a native adapter.
            if not lib.rx_node_check(run, own, len(own)) or lib.rx_node_check(run, other, len(other)):
                raise ValueError("native binding mismatch")
        # Include file bytes and unexpected journals in the comparison.
        if list(source.iterdir()) != [db] or db.read_bytes() != before:
            raise ValueError("authoritative archive changed")
    # Release the original only after checking that no source bytes changed.
    finally:
        os.close(lock)


def run(binary, configs, level):
    """Build the offline integration probe outside the isolated runtime."""
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level, Path(__file__).with_suffix(".xlls"))
        ptr, size = c.c_void_p, c.c_uint64
        lib.rx_node_copy.argtypes = [ptr, size, ptr, size, c.c_int, ptr]
        lib.rx_node_check.argtypes = [ptr, ptr, size]
        lib.rx_node_copy.restype = lib.rx_node_check.restype = c.c_bool
        with tempfile.TemporaryDirectory(dir=BUILD) as runtime:
            check(lib, binary, configs, Path(runtime))


# Only explicit verification creates throwaway stores.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("--level", required=True, choices=["0", "3"])
    args = parser.parse_args()
    run(args.binary, args.configs, "-O" + args.level)
