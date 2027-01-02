#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare untimed admission reads on the same independently generated signed journal."""

import argparse
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace

from generation_copy import Case
from growth import capture, combine
from incremental import BUILD, FULL, PROFILE, digest, plan, require, sweep
from prefix import le, tip
from resume import Resumed, bind, build, projected
from stream_writer import session


class SignedCase(Case):
    """Build only the source history needed by the independent path verifier."""

    def __init__(self, root, source, name):
        """Keep staged records on disk and retain only fixture references and metadata."""
        tiny = name == "tiny"
        families = json.loads((source / "records.json").read_text())
        lengths = {k: n + 1 for k, (n, _) in sweep.FAMILIES.items()} if tiny else {"ticket": 5, "fallback": 5}
        require({k: len(v) for k, v in families.items()} == lengths, "capture census")
        group = families if tiny else {name: families[name]}
        refs = combine(source, group, 200 if tiny else 4)
        require(sum(len(x) - 1 for x in group.values()) == (1000 if tiny else 4), "transitions")
        require(len(refs) == (999 if tiny else 5), "distinct signed versions")
        versions = plan(source, refs, 8, root, capture)
        identity = digest(b"instance") + versions[0].target[:32] + (PROFILE if tiny else FULL) + bytes(1)
        h = SimpleNamespace(directory=root, versions=versions, identity=identity, entries=[],
                            tips=[tip(identity, 0, 0, bytes(32), b"")])
        self.old, self.n, self.refs = h, len(refs), refs
        self.capacity = max(v.size for v in versions) + 49
        self.states, self.captures = None, source


def comparisons(versions, policy, work):
    """Separate the index comparison sources from common validation and view work."""
    n = len(versions)
    # Every direct location read still makes one exact key comparison.
    if policy == "indexed":
        return dict(sort=work[2], links=work[3], ancestors=work[4], locations=work[0])
    pairs = n * (n - 1) // 2
    reuse = policy == "linear"
    duplicate = ancestry = 0
    # The linear parent scan continues checking duplicates after the checkpoint is found.
    for i, v in enumerate(versions):
        # Reuse avoids the parent scan except at a nonconsecutive delta.
        if reuse and (len(v.path) == 1 or v.path[-2] == i - 1):
            continue
        duplicate += i
        ancestry += i - v.path[0]
    return dict(replay=pairs, candidate=pairs, links=pairs, duplicate=duplicate, ancestors=ancestry,
                locations=projected(versions, n, reuse)[2])


def measure(lib, root, source, name):
    """Count only admission and check all views separately after scratch poisoning."""
    case = SignedCase(root, source, name)
    h = case.old
    with session(lib, case):
        pass
    disk = root / "db"
    end = 0
    with (disk / "log").open("wb") as out:
        # Construct the independent single-insert oracle one transaction at a time.
        for i, version in enumerate(h.versions):
            record = (root / str(i)).read_bytes()
            parent = capture(source, i, case.refs[i])[0][:32]
            h.entries.append(version.target + parent + digest(record) + le(len(record)))
            payload = bytes(1) + le(32) + version.target[:32] + le(len(record)) + record
            end += 213 + len(payload)
            h.tips.append(tip(h.identity, i + 1, end, h.tips[-1][-32:], payload))
            out.write(h.tips[-1])
            out.write(payload)
    (disk / "tip").write_bytes(h.tips[-1])
    print(name, case.n, "log", end, "unique bytes", sum(v.size for v in h.versions))
    # Each pass uses a fresh pin, path and gate on exactly the same committed bytes.
    for policy in ("exhaustive", "linear", "indexed"):
        lib.reuse, lib.indexed = policy != "exhaustive", policy == "indexed"
        stream = Resumed(lib, case, case.n)
        require(stream.opened, "admission")
        # Path checks use the accepted capture, independent of all replay policies.
        try:
            counts = comparisons(h.versions, policy, stream.work)
            case.paths(lib, h, stream.reader(), reversed(range(case.n)))
            print(name, policy, "reads/bytes", *stream.work[:2], "index comparisons", counts,
                  "total", sum(counts.values()),
                  "path capacity", len(stream.path.storage))
        # Never retain a descriptor or arena between policies.
        finally:
            require(lib.rx_stream_close(stream.handle), "release")
        del stream


def main():
    """Run the full signed comparison outside ordinary test discovery."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--large", action="store_true")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    args = parser.parse_args()
    require(args.tiny or args.full, "provide signed inputs")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bind(build(Path(tmp), "-O3", Path(__file__).with_name("resume.xlls"), args.large))
        # Each independent history gets a separate temporary directory.
        for name, source in (("tiny", args.tiny), ("fallback", args.full), ("ticket", args.full)):
            # Allow the larger Tiny cohort to run separately from Full.
            if source:
                with tempfile.TemporaryDirectory(dir=BUILD) as root:
                    measure(lib, Path(root), source, name)


# The explicit CLI controls all native work.
if __name__ == "__main__":
    main()
