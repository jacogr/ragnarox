# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Resume signed transitions from the prior block's reopened stored map."""

import argparse
from collections import deque
import ctypes as c
from hashlib import blake2b
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / x) for x in ("stf", "chain")]
import blockreplay as replay
from blockreplay import Fact, Output, Span, verify


def library(out, level):
    """Build the exact native storage adapter separately from the STF."""
    imports = ["-I", "rx-storage=storage", "-I", "rx-types=types",
               "-I", "rx-codecs=codecs", "-I", "rx-chain=chain", "-I", "vendor/xllc-bindings/bindings/libc"]
    image = verify.build_library(out, HERE / "archive.xlls", imports, level=level,
                                 libraries=(ROOT / "build/storage/sqlite3.o",))
    size, ptr = c.c_uint64, c.c_void_p
    image.rx_archive.argtypes = [c.c_bool, ptr, ptr, ptr, size, size, size, size, ptr, ptr]
    image.rx_archive.restype = c.c_bool
    image.rx_archive_release.argtypes = [ptr]
    image.rx_archive_release.restype = None
    return image


def restore(db, engine, wire, file, full=False):
    """Compare every key, value, root and retained signed header after reopen."""
    path = bytes(file.resolve()) + bytes(1)
    digest = blake2b(engine.headers[0], digest_size=32).digest()
    fields = [path, wire, digest, engine.root, engine.sealer, engine.accumulated]
    src = (Span * len(fields))(*(Span(v, len(v)) for v in fields))
    count, depth = len(engine.state), len(engine.headers)
    state = verify.array(engine.state.items())
    output, headers = (Output * count)(), (Fact * depth)()
    # RXB1 uses at most nine bytes per natural length and 31 bytes per key.
    # Fixed fields include magic, geometry, two hashes, entry count and checksum.
    fixed = 4 + 8 + 64 + 8 + 32
    capacity = fixed + 3 * 9 + len(wire) + len(engine.sealer) + len(engine.accumulated)
    capacity += count * 40 + sum(map(len, engine.state.values()))
    links = sum(len(h) + 96 for h in engine.headers)
    arena = c.c_void_p()
    # Copy all views while the caller-owned buffers remain live.
    try:
        # Each successful import is followed by a separate database session.
        if not db.rx_archive(full, c.byref(arena), src, state, count, capacity, depth, links, output, headers):
            raise RuntimeError(f"{file.name} failed to persist or reopen {digest.hex()}")
        recovered = {bytes(r.key): c.string_at(r.data, r.length) for r in output}
        ancestry = [c.string_at(h.data, h.length) for h in headers]
    # Failed calls may have reserved part of the arena.
    finally:
        db.rx_archive_release(c.byref(arena))
    root = engine.commitment(recovered)
    # Neither a matching root alone nor a matching map alone suffices.
    if recovered != engine.state or root != engine.root or ancestry != list(engine.headers):
        raise RuntimeError(f"{file.name} recovered another branch or map")
    engine.state, engine.root = recovered, root
    engine.headers = deque(ancestry, maxlen=engine.headers.maxlen)


class Persistent:
    """Forward ordinary replay operations through the same reopened database."""

    def __init__(self, engine, db, file):
        """Reuse only the engine across independent trace families."""
        self.engine, self.db, self.file = engine, db, file

    def __getattr__(self, name):
        """Expose the underlying facts and native framing functions."""
        return getattr(self.engine, name)

    def start(self, header, state):
        """Store and reopen the anchor before any transition."""
        self.engine.start(header, state)
        restore(self.db, self.engine, header, self.file)
        return self.engine.root

    def step(self, wire, slot):
        """Preserve rejection checks and continue from the restored map."""
        self.engine.step(wire, slot)
        restore(self.db, self.engine, wire, self.file)
        return self.engine.state, self.engine.root


def tiny(engine, db, out, vectors):
    """Use the ordinary signed replay with a database per family."""
    traces = replay.traces
    # Match the signed binary and state manifests before reading any inputs.
    if traces.BINARY.keys() != replay.sweep.FAMILIES.keys() or traces.examples.REVISION != verify.REVISION:
        raise ValueError("trace manifest drift")
    total = size = 0
    # Include the genesis and all transitions in the retained size.
    for family in replay.sweep.FAMILIES:
        path = out / (family + ".sqlite")
        n = replay.family_steps(Persistent(engine, db, path), vectors, family)
        total += n
        size += path.stat().st_size
        print(family, n, "transitions,", path.stat().st_size, "bytes", flush=True)
    # No family may silently disappear from the replay.
    if total != 1000:
        raise ValueError(f"incomplete replay with {total} steps")
    print("Tiny", total, "transitions,", size, "bytes")


def full(engine, db, out):
    """Use both schedule classes, competing signed forks and a shared anchor."""
    import signed
    keys = signed.fixture(1023)["keys"]
    ed, _ = signed.ed25519(1023, b"")
    # Separate the two genesis states even though the fixture headers coincide.
    for ticket in (False, True):
        path = out / f"{ticket}.sqlite"
        state, context, offset = signed.genesis(1023, ticket, keys, ed)
        # Reimport the same genesis to start the sibling in this database.
        for first in (1, 2):
            header = bytes(297)
            engine.start(header, state)
            restore(db, engine, header, path, True)
            # Both branches reach the same slot through distinct parent roots.
            for slot in (first, 3):
                wire = signed.block(engine.headers[0], engine.root, slot, context)
                after, root = engine.step(wire, slot)
                # Compare the complete map with an independent Python trie.
                if root != signed.commitment(list(after.items())):
                    raise ValueError("Full root mismatch")
                width = 33 if ticket else 32
                start = offset + slot * width
                # Check the schedule entry and absence of executed work.
                if engine.sealer != after[replay.key(4)][start:start + width] or engine.accumulated:
                    raise ValueError("Full transition facts mismatch")
                restore(db, engine, wire, path, True)
        print("Full", "ticket" if ticket else "fallback", path.stat().st_size, "bytes", flush=True)


def main():
    """Initialize a single ring capacity and build both bridges separately."""
    parser = argparse.ArgumentParser()
    parser.add_argument("vectors", type=Path)
    parser.add_argument("profile", choices=("tiny", "full"))
    parser.add_argument("--level", choices=("0", "3"), required=True)
    args = parser.parse_args()
    level = "-O" + args.level
    with tempfile.TemporaryDirectory(dir=ROOT / "build/storage") as directory:
        out = Path(directory)
        (out / "db").mkdir()
        db = library(out / "db", level)
        engine = replay.native(out, args.vectors, level, full=args.profile == "full")
        # Full uses generated test identities while Tiny uses the pinned trace corpus.
        if args.profile == "full":
            full(engine, db, out)
        # The pinned replay authenticates each numbered binary before execution.
        else:
            tiny(engine, db, out, args.vectors)


# Keep offline imports independent of native compilation and fixture generation.
if __name__ == "__main__":
    main()
