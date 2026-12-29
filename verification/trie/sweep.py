#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check all pinned tiny RawState traces from a local vector directory."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile

import verify

# Step count and SHA-256 of sorted checksum lines, including genesis.
FAMILIES = {
    "fallback": (100, "b8ff5f7a3cf6d37526f7c2dde2cc37a4d0027859dda43ab49982636ca5f21dad"),
    "fuzzy": (200, "7169b64d4ac0cadaeef95e179a5c0d8e59f177e86e1277c7bab5b8be8cd18545"),
    "fuzzy_light": (200, "a85ff4d129cf450f955825f1fde22947e7ffa397e780af4adf17bac3e9515f3a"),
    "preimages": (100, "2a94efe07572323ca62ecc3abfd883d67774e800eb7d005ed55a8af5cad07846"),
    "preimages_light": (100, "b13862aa841e16b21807748c3fb59c274201b2b989de5b3dec6dbbe20a19d51f"),
    "safrole": (100, "fbb91a6b90ca6a5befd69c3ddebdf3252df2549d79d19da3f9740313e689b4f4"),
    "storage": (100, "962fe6f815ecb46b07888d41122d267d5d6a3abd60584db919ef543dc6668bed"),
    "storage_light": (100, "542115a92760962e61978c7a9297bd0b4d04d51b5533f228adbbea3cec22376e"),
}


def manifest(root, family, steps, expected):
    """Authenticate all expected files before parsing any state in this family."""
    prefix = f"traces/{family}/"
    names = [prefix + "genesis.json"]
    names.extend(prefix + f"{step:08}.json" for step in range(1, steps + 1))
    # Retain only the digests between the preflight and the replay.
    checks = {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}
    lines = "".join(f"{checks[name]}  {name}\n" for name in sorted(names))
    # The pinned manifest covers both the file bytes and their positions.
    if hashlib.sha256(lines.encode()).hexdigest() != expected:
        raise ValueError(f"{family}: checksum manifest mismatch at {verify.REVISION}")
    return checks


def step_states(root, name, digest, first):
    """Release JSON and raw input buffers before the next step."""
    raw = (root / name).read_bytes()
    # Do not parse a file changed since the family preflight.
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("file changed after preflight")
    data = json.loads(raw)
    # Genesis supplies a single starting state without an edit sequence.
    if first:
        return None, verify.snapshot(data["state"])
    return verify.snapshot(data["pre_state"]), verify.snapshot(data["post_state"])


def check_family(lib, root, checks, totals):
    """Check genesis then each consecutive pair in manifest insertion order."""
    previous = None
    # Carry only the previous raw state across file boundaries.
    for name, digest in checks.items():
        try:
            before, after = step_states(root, name, digest, previous is None)
            # Genesis anchors the first continuity check.
            if before is None:
                verify.rebuild(lib, name, after)
                totals["genesis"] += 1
            # Every numbered step must continue the same supplied state.
            else:
                # Compare both the supplied identity and the exact raw mapping.
                if previous != before:
                    raise ValueError("pre-state differs from preceding state")
                totals["links"] += 1
                verify.rebuild(lib, name + " pre", before)
                totals["pre"] += 1
                verify.rebuild(lib, name + " post", after)
                totals["post"] += 1
                deleted, replaced, inserted = verify.replay(lib, name, before, after)
                totals["deleted"] += deleted
                totals["replaced"] += replaced
                totals["inserted"] += inserted
                totals["replays"] += 1
            previous = after
            del before, after
        # Identify the first failing step even for format and IO errors.
        except (ValueError, KeyError, TypeError, OSError) as exc:
            raise ValueError(f"{name}: {exc}") from exc


def summary(counts):
    """Report rebuilds separately from incremental endpoint comparisons."""
    rebuilt = counts["genesis"] + counts["pre"] + counts["post"]
    return " ".join([f"rebuilt={rebuilt}"] + [f"{k}={v}" for k, v in counts.items()])


def main():
    """Report completed comparisons and unprocessed files even on early failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    totals = dict.fromkeys(("genesis", "links", "pre", "post", "replays",
                            "deleted", "replaced", "inserted"), 0)
    expected = sum(count + 1 for count, _ in FAMILIES.values())
    build = verify.ROOT / "build"
    build.mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=build) as temp:
            lib = verify.compile_bridge(Path(temp))
            # Each independent chain starts with its own genesis.
            for family, (steps, digest) in FAMILIES.items():
                checks = manifest(args.root, family, steps, digest)
                prior = totals.copy()
                check_family(lib, args.root, checks, totals)
                print(family, summary({k: v - prior[k] for k, v in totals.items()}), flush=True)
    # Stop on the first failure without counting unvisited files as passes.
    except (ValueError, OSError) as exc:
        raise SystemExit(f"First failure: {exc}") from exc
    finally:
        remaining = expected - totals["genesis"] - totals["replays"]
        print(verify.REVISION, summary(totals), f"incomplete={remaining} skipped=0")


# Keep the streaming helpers importable for generated tests.
if __name__ == "__main__":
    main()
