#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compute recent history from isolated STF inputs or a complete tiny block."""

import argparse
import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "verification/codec"))
import components
import examples
from verify import build_library


def native(out):
    """Compile the history adapter in its own directory beside other bridges."""
    directory = out / "history"
    directory.mkdir()
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs", "-I", "rx-merkle=merkle"]
    lib = build_library(directory, HERE / "history.xlls", imports)
    lib.rx_recent.argtypes = [c.c_int32] + [c.c_void_p, c.c_uint64] * 3 + [
        c.c_void_p, c.c_void_p, c.c_uint64, c.c_void_p]
    lib.rx_recent.restype = c.c_bool
    return lib


def compute(lib, mode, prior, data, outputs):
    """Size the new record, possible peak growth and staging from inputs alone."""
    capacity = len(prior) + len(data) + len(outputs) + 256
    result = (c.c_uint64 * 2)()
    dest = c.create_string_buffer(capacity)
    scratch = c.create_string_buffer(capacity)
    # A failed transition never contributes to coverage counts.
    if not lib.rx_recent(mode, prior, len(prior), data, len(data), outputs, len(outputs),
                         dest, scratch, capacity, result):
        raise ValueError("invalid history input or insufficient fixture storage")
    return dest.raw[:result[0]], result[1]


def transition(lib, prior, block, outputs):
    """Return C(3), eviction, nonempty log and package count for one tiny step."""
    encoded, count = compute(lib, 2, prior, block, outputs)
    # Successful decoding guarantees canonical counts at the start of both fields.
    return encoded, prior[0] == 8, outputs[0] != 0, count


def isolated(lib, root, profile):
    """Check original C(3) binary spans after authenticating the entire case."""
    mode, cores = {"tiny": (0, 2), "full": (1, 341)}[profile]
    count = 0
    # Compare each case independently with its supplied posterior state.
    for path, raw, source in components.fixtures(root, "history", profile):
        try:
            before, after = components.spans(raw, source, "history", cores)
            size = len(components.prefix("history", source["input"]))
            actual, _ = compute(lib, mode, before[2], raw[:size], b"")
            # A different byte length also fails this equality check.
            if actual != after[2]:
                raise ValueError("computed C(3) differs from supplied post-state")
        # Identify the first failing file before aborting the sweep.
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        count += 1
    return count


def main():
    """Run only isolated fixtures here. The joint runner supplies trace blocks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=examples.ROOT / "build") as tmp:
        lib = native(Path(tmp))
        # Never infer the profile from the fixture dimensions.
        for profile in ("tiny", "full"):
            print(f"{profile} history cases={isolated(lib, args.root, profile)}")


# Keep the adapter importable for the shared replay.
if __name__ == "__main__":
    main()
