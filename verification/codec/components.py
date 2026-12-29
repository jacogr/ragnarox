#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare C(1), C(2) and C(3) with original tiny and full STF byte spans."""

import argparse
from collections import Counter
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile

import examples
from traces import natural
from verify import build_library, octets

CASES = {
    "authorizations": ("auth_pool_full_alternating-1", "auth_pool_interleaved_duplicate-1",
                       "progress_authorizations-1", "progress_authorizations-2", "progress_authorizations-3"),
    "history": tuple(f"progress_blocks_history-{i}" for i in range(1, 5)),
}

# SHA-256 of path-sorted checksum lines at examples.REVISION, including both file types.
PINS = {
    "stf/authorizations/tiny": "c577b95888a9ff23eaa26ef3723e3d7a4942770816e20bb3f135aa9afce66058",
    "stf/authorizations/full": "30a79e1720bb755b0f7147f9f40583679e42697c843623b69a64638efdde6c6a",
    "stf/history/tiny": "93b4474a21fcfcbf6d73308bf67cdbe296a9cf92e833b000f76093e060c79772",
    "stf/history/full": "25f5782c0f5bffa052fdc31bb7ddafd94a7bdc338a93a83aec0e8c52562b4b6c",
}


def compile_bridge(out):
    """Use a separate library with the existing byte comparison ABI."""
    imports = ["-I", "rx-types=types", "-I", "rx-codecs=codecs", "-I", "rx-merkle=merkle"]
    lib = build_library(out, examples.HERE / "components.xlls", imports)
    ptr = c.c_void_p
    lib.rx_roundtrip.argtypes = [c.c_int32, c.c_bool, ptr, c.c_uint64, ptr, ptr]
    lib.rx_roundtrip.restype = c.c_bool
    return lib


def fixtures(root, family, profile):
    """Authenticate all case names and bytes before parsing the first pair."""
    base = f"stf/{family}/{profile}"
    paths = [f"{base}/{stem}" for stem in CASES[family]]
    files = {path + ext: (root / (path + ext)).read_bytes() for path in paths for ext in (".bin", ".json")}
    lines = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Bind the original JSON and binary to their profile and position.
    if hashlib.sha256(lines.encode()).hexdigest() != PINS[base]:
        raise ValueError(f"{base}: expected unchanged files at {examples.REVISION}")
    # Reuse the same bytes after verification.
    for path in paths:
        yield path, files[path + ".bin"], json.loads(files[path + ".json"])


def pairs(items):
    """Keep package keys in the supplied order and use one count."""
    return natural(len(items)) + b"".join(
        octets(p["hash"], 32) + octets(p["exports_root"], 32) for p in items
    )


def prefix(family, fields):
    """Reconstruct only the STF input framing, without evaluating it."""
    slot = fields["slot"].to_bytes(4, "little")
    # The authorization schema projects guarantees into core and hash pairs.
    if family == "authorizations":
        auths = fields["auths"]
        return slot + natural(len(auths)) + b"".join(
            item["core"].to_bytes(2, "little") + octets(item["auth_hash"], 32) for item in auths
        )
    hashes = b"".join(octets(fields[key], 32) for key in ("header_hash", "parent_state_root", "accumulate_root"))
    return hashes + slot + pairs(fields["work_packages"])


def authorization(state, cores):
    """Frame C(1) and C(2) independently from each JSON core."""
    pools, queues = state["auth_pools"], state["auth_queues"]
    # Neither outer sequence nor any fixed queue has a count prefix.
    if len(pools) != cores or len(queues) != cores or any(len(q) != 80 for q in queues):
        raise ValueError("wrong authorization dimensions")
    pool_bytes = b"".join(natural(len(pool)) + b"".join(octets(h, 32) for h in pool) for pool in pools)
    queue_bytes = b"".join(octets(h, 32) for queue in queues for h in queue)
    return [(1, pool_bytes), (2, queue_bytes)]


def history(beta):
    """Frame C(3) in Gray Paper state serialization order, preserving absent peak heights."""
    records, peaks = beta["history"], beta["mmr"]["peaks"]
    data = bytearray(natural(len(records)))
    # The schema names the second hash beefy_root and places it before the state root.
    for record in records:
        data.extend(octets(record["header_hash"], 32))
        data.extend(octets(record["beefy_root"], 32))
        data.extend(octets(record["state_root"], 32))
        data.extend(record["slot"].to_bytes(4, "little"))
        data.extend(pairs(record["reported"]))
    data.extend(natural(len(peaks)))
    # A missing height is one zero tag, distinct from a present zero digest.
    for peak in peaks:
        data.extend(b"\x00" if peak is None else b"\x01" + octets(peak, 32))
    return [(3, bytes(data))]


def spans(raw, source, family, cores):
    """Require the full envelope to match before returning original state bytes."""
    start = prefix(family, source["input"])
    # Both modules encode a NULL output with no bytes between states.
    if source["output"] is not None or not raw.startswith(start):
        raise ValueError("unexpected STF input or output")
    pos = len(start)
    fields = []
    # Match each component independently so a shifted boundary cannot pass.
    for side in ("pre_state", "post_state"):
        state = source[side]
        parts = authorization(state, cores) if family == "authorizations" else history(state["beta"])
        # Supply native codecs with slices of the authenticated binary.
        for chapter, expected in parts:
            end = pos + len(expected)
            actual = raw[pos:end]
            # Reject truncation and JSON disagreement before decoding.
            if actual != expected:
                raise ValueError(f"{side} C({chapter}) mismatch at offset {pos}")
            fields.append((side, chapter, actual))
            pos = end
    # The post-state must end at the original file boundary.
    if pos != len(raw):
        raise ValueError("trailing STF bytes")
    return fields


def main():
    """Report each configuration separately and stop on the first discrepancy."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=examples.ROOT / "build") as tmp:
        lib = compile_bridge(Path(tmp))
        # Never infer the profile from identical history examples.
        for profile, cores in (("tiny", 2), ("full", 341)):
            counts = Counter()
            # Authenticate and process a single family at a time.
            for family in CASES:
                # A case succeeds only when both state snapshots round-trip.
                for path, raw, source in fixtures(args.root, family, profile):
                    # Identify the upstream example on an independent framing failure.
                    try:
                        fields = spans(raw, source, family, cores)
                    # Preserve the offending component and its byte offset.
                    except ValueError as exc:
                        raise ValueError(f"{path}: {exc}") from exc
                    # Decode and re-encode every component in its own exact buffer.
                    for side, chapter, data in fields:
                        label = f"{path} {side} C({chapter})"
                        examples.roundtrip(lib, label, chapter, profile == "full", data)
                        counts[f"C({chapter})"] += 1
                    counts[family] += 1
            print(f"{profile}: {dict(counts)}")


# Keep independent framing helpers available to focused host tests.
if __name__ == "__main__":
    main()
