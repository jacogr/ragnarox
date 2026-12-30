#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run the authorization transition against pinned isolated cases or a tiny trace block."""

import argparse
import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "verification/codec"))
import components
import verify


def native(out):
    """Compile the native transition and bind its explicit buffer lengths."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs"]
    lib = verify.build_library(out, HERE / "authorization.xlls", imports)
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_auth.argtypes = [c.c_bool, c.c_bool, ptr, size, ptr, size, ptr, size, ptr, ptr, ptr, size, ptr]
    lib.rx_auth.restype = size
    return lib


def transition(lib, prior, queues, data, *, full=False, trace=True):
    """Compute C(1) from prior pools, supplied posterior queues and original input."""
    capacity = (341 if full else 2) * 257
    out, stage, storage = (c.create_string_buffer(capacity) for _ in range(3))
    queue = c.create_string_buffer(queues, len(queues))
    removed = c.c_uint64()
    length = lib.rx_auth(full, trace, prior, len(prior), queue, len(queues), data, len(data),
                         out, stage, storage, capacity, c.byref(removed))
    # A complete C(1) has at least one count per core.
    if not 0 < length <= capacity:
        raise ValueError("invalid authorization input or output length")
    # Compare the native input buffer itself, including all unselected queue positions.
    if queue.raw != queues:
        raise ValueError("authorization changed the supplied C(2)")
    return out.raw[:length], removed.value


def isolated(lib, root, profile):
    """Take projected input bytes from the original authenticated envelope."""
    full = profile == "full"
    cases = removals = 0
    # The independent codec adapter authenticates both JSON and binary before framing.
    for path, raw, source in components.fixtures(root, "authorizations", profile):
        spans = components.spans(raw, source, "authorizations", 341 if full else 2)
        prior, before, expected, queues = (data for _, _, data in spans)
        size = len(components.prefix("authorizations", source["input"]))
        # The isolated STF has no accumulation step to modify queues.
        if before != queues:
            raise ValueError(f"{path}: isolated queues differ")
        # Identify the first rejected case without skipping it.
        try:
            actual, removed = transition(lib, prior, queues, raw[:size], full=full, trace=False)
        # Keep the upstream path with any native failure.
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        # The posterior pool bytes are only an independent comparison target.
        if actual != expected:
            raise ValueError(f"{path}: C(1) mismatch")
        cases += 1
        removals += removed
    print(f"{profile}: {cases} exact pools, {cases} unchanged queues, {removals} removals")


def main():
    """Run both pinned profiles outside ordinary checks."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        lib = native(Path(tmp))
        # Keep tiny and full results distinct.
        for profile in ("tiny", "full"):
            isolated(lib, args.root, profile)


# Expose the native transition to the shared replay runner.
if __name__ == "__main__":
    main()
