# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Derive complete state from genesis and a sequence of signed blocks."""

from collections import deque
import argparse
import ctypes as c
import json
import tempfile
from hashlib import blake2b
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from statisticstrace import Span, key, verify, sweep, traces
sys.path.insert(0, str(verify.ROOT / "verification/crypto"))
import bander
import transitionfacts

CHAPTERS = tuple(key(i) for i in range(1, 17))


class Fact(c.Structure):
    """Borrow one binary span until the native replay arena is released."""

    _fields_ = [("data", c.c_void_p), ("length", c.c_uint64)]


class Output(c.Structure):
    """Use a raw data pointer for values that can include zero octets."""

    _fields_ = [("key", c.c_uint8 * 31), ("data", c.c_void_p), ("length", c.c_uint64)]


def native(out: Path, root: Path, level: str, *, full=False):
    """Build the linked STF and root calculator. Only SRS bytes come from root."""
    imports = ["-I", "rx-storage=storage", "-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs",
               "-I", "rx-crypto=lib/crypto", "-I", "rx-merkle=merkle", "-I", "rx-pvm=pvm",
               "-I", "vendor/xllc-bindings/bindings/libc"]
    # Select both the transition constants and matching verification setup.
    if full:
        imports.append("-Dreplay_full")
    lib = verify.build_library(out, HERE / "blockreplay.xlls", imports, level=level, libraries=(bander.build(),))
    bander.initialize(lib, root, 1023 if full else 6)
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_record_size.restype = size
    # Match the stride before reading or writing any host array.
    if lib.rx_record_size() != c.sizeof(Output) or c.sizeof(Output) != c.sizeof(verify.Entry):
        raise ValueError("state entry layout mismatch")
    lib.rx_signed.argtypes = [ptr, c.c_bool]
    lib.rx_signed.restype = size
    lib.rx_extent.argtypes = [ptr]
    lib.rx_extent.restype = size
    lib.rx_step.argtypes = [ptr, ptr, ptr, size, size, c.c_uint32, size, size, size, size, ptr, ptr, ptr]
    lib.rx_step.restype = size
    lib.rx_release.argtypes = [ptr]
    lib.rx_release.restype = None
    other = out / "trie"
    other.mkdir()
    trie = verify.build_library(other, verify.HERE / "bridge.xlls", [], level=level)
    trie.rx_entry_size.restype = size
    # Both native libraries must accept the same raw map format.
    if trie.rx_entry_size() != c.sizeof(verify.Entry):
        raise ValueError("trie layout mismatch")
    trie.rx_rebuild.argtypes = [ptr, size, ptr, ptr]
    trie.rx_rebuild.restype = c.c_bool
    return Engine(lib, trie, full=full)


class Engine:
    """Hold the checked map, root, signed ancestors and transition facts."""

    def __init__(self, lib, trie, *, full=False):
        """Start without an authenticated parent."""
        self.lib, self.trie = lib, trie
        self.headers = deque(maxlen=14400 if full else 24)
        self.state, self.root = {}, b""
        self.sealer, self.accumulated = b"", b""

    def commitment(self, state):
        """Rebuild the trie from the complete newly derived dictionary."""
        entries = verify.array(state.items())
        order = (c.c_uint64 * len(entries))()
        digest = c.create_string_buffer(32)
        # Discard output storage on failure.
        if not self.trie.rx_rebuild(entries, len(entries), order, digest):
            raise ValueError("trie construction failed")
        return digest.raw

    def start(self, genesis_header: bytes, genesis_state: dict[bytes, bytes]) -> bytes:
        """Reset the entire chain and bind its initial map to the supplied header."""
        self.headers.clear()
        self.state, self.root = {}, b""
        self.sealer, self.accumulated = b"", b""
        # Require immutable backing for every retained input.
        if not isinstance(genesis_header, bytes) or any(
                not isinstance(k, bytes) or len(k) != 31 or not isinstance(v, bytes)
                for k, v in genesis_state.items()):
            raise ValueError("malformed genesis")
        wire = Span(genesis_header, len(genesis_header))
        # Verify the exact signed header extent and complete positional state.
        if not self.lib.rx_signed(c.byref(wire), True) or not all(k in genesis_state for k in CHAPTERS):
            raise ValueError("incomplete genesis")
        self.root = self.commitment(genesis_state)
        self.state = genesis_state.copy()
        self.headers.append(genesis_header)
        return self.root

    def step(self, block: bytes, ceiling: int) -> tuple[dict[bytes, bytes], bytes]:
        """Advance only after successful native execution and root calculation."""
        # Reject uninitialized chains and values that would truncate over FFI.
        if not self.headers or not isinstance(block, bytes) or not 0 <= ceiling < 1 << 32:
            raise ValueError("invalid step")
        parent = blake2b(self.headers[0], digest_size=32).digest()
        # Check both links before allocating the workspace.
        if block[:64] != parent + self.root:
            raise ValueError("broken chain link")
        wire = Span(block, len(block))
        length = self.lib.rx_signed(c.byref(wire), False)
        # Retain exactly the header prefix, excluding the extrinsic.
        if not length:
            raise ValueError("malformed header")
        values = [self.state[k] for k in CHAPTERS] + [block, *self.headers, parent, self.root]
        src = (Span * len(values))(*(Span(v, len(v)) for v in values))
        extra = verify.array(sorted((k, v) for k, v in self.state.items() if k not in CHAPTERS))
        size = max(1 << 20, sum(map(len, values)))
        n = len(extra) + 512
        frames, bulk = 8, 1 << 18
        # The offline verifier has a finite workspace. Exhaustion is a local
        # error and never changes the guest gas, journal or chain head.
        for attempt in range(5):
            phase = c.c_uint64()
            facts = (Fact * 2)()
            arena = c.c_void_p()
            rows = (Output * (n + 16))()
            # Keep native values alive until every output byte has been copied.
            try:
                count = self.lib.rx_step(c.byref(arena), src, extra, len(extra), len(self.headers),
                                         ceiling, n, frames, bulk, size, rows, c.byref(phase), facts)
                # Repeat only for execution or serialization capacity.
                if not count and phase.value in (5, 6):
                    frames *= 2
                    n *= 2
                    bulk *= 2
                    size *= 2
                    continue
                # Never copy a failed or out-of-range map.
                if not 16 <= count <= len(rows):
                    raise ValueError(f"rejected at stage {phase.value}")
                # Preserve the verified schedule item and executed report identities.
                if (facts[0].length not in (32, 33) or not facts[0].data or facts[1].length % 32
                        or (facts[1].length and not facts[1].data)):
                    raise ValueError("invalid transition facts")
                sealer, accumulated = (c.string_at(f.data, f.length) for f in facts)
                candidate = {bytes(r.key): c.string_at(r.data, r.length) for r in rows[:count]}
                # Every key must have exactly one serialized value.
                if len(candidate) != count:
                    raise ValueError("duplicate key")
                break
            # Release this arena on retry and rejection as well as success.
            finally:
                self.lib.rx_release(c.byref(arena))
        # All growth attempts left the original engine untouched.
        else:
            raise ValueError("insufficient replay workspace")
        digest = self.commitment(candidate)
        self.headers.appendleft(block[:length])
        self.state, self.root = candidate, digest
        self.sealer, self.accumulated = sealer, accumulated
        return candidate.copy(), digest


def state_size(entries):
    """Measure only the computed prior raw state, independent of dictionary order."""
    return 32 + len(traces.natural(len(entries))) + sum(
        31 + len(traces.natural(len(v))) + len(v) for v in entries.values()
    )


def compare(label, actual, root, expected):
    """Stop at the first differing raw key, then check the complete commitment."""
    target, digest = verify.snapshot(expected)
    # Include missing and surplus keys in the same canonical ordering.
    for k in sorted(actual.keys() | target.keys()):
        # Distinguish an empty value from an absent key.
        if actual.get(k) != target.get(k):
            raise ValueError(f"{label} differs at key {k.hex()}")
    # Identical dictionary bytes still need an independent trie check.
    if root != digest:
        raise ValueError(f"{label} got root {root.hex()}, expected {digest.hex()}")


def reject_cases(engine, block, slot):
    """Reject tampering at independent stages without consuming the original block."""
    before = engine.state.copy(), engine.root, tuple(engine.headers), engine.sealer, engine.accumulated
    header = engine.lib.rx_signed(c.byref(Span(block, len(block))), False)

    def flip(index):
        """Mutate one original wire octet without changing any lengths."""
        return block[:index] + bytes([block[index] ^ 1]) + block[index + 1:]

    cases = [(block, slot - 1), (block[:-1], slot), (block + b"\0", slot)]
    # Parent, prior state, extrinsic commitment and seal are separate checks.
    for index in (0, 32, 64, header - 1):
        cases.append((flip(index), slot))
    # Every rejection must preserve the state, root and exact retained header sequence.
    for wire, ceiling in cases:
        # Submit each damaged input through the ordinary execution path.
        try:
            engine.step(wire, ceiling)
        # Expect rejection and check that the original head is still usable.
        except ValueError:
            # Even a failed proof after staging must leave the chain intact.
            if (engine.state, engine.root, tuple(engine.headers), engine.sealer, engine.accumulated) != before:
                raise ValueError("published a rejected block")
        # Any accepted mutation invalidates this run.
        else:
            raise ValueError("accepted a modified block or stale ceiling")


def family_steps(engine, root, family):
    """Use only the initial signed header, genesis map and subsequent signed blocks."""
    checks, binary = traces.authenticate(root, family)
    prefix = f"traces/{family}/"
    path = prefix + "genesis"
    data = json.loads(traces.checked(root, path + ".json", checks[path + ".json"]))
    raw = traces.checked(root, path + ".bin", binary[path + ".bin"])
    header, _, _ = traces.frame(raw, data, True)
    entries, genesis = verify.snapshot(data["state"])
    # The genesis commitment must be reproduced before the first block.
    if engine.start(header, entries) != genesis:
        raise ValueError(f"{path} root mismatch")
    reports = {}
    steps = sweep.FAMILIES[family][0]
    # No later raw-state value or length is passed to the transition.
    for number in range(1, steps + 1):
        path = prefix + f"{number:08}"
        raw = traces.checked(root, path + ".bin", binary[path + ".bin"])
        prior, previous = entries, engine.root
        tail = raw[state_size(prior):]
        span = Span(tail, len(tail))
        length = engine.lib.rx_extent(c.byref(span))
        # Parse only the current signed block to find the oracle boundary.
        if not 0 < length < len(tail):
            raise ValueError(f"{path} invalid block extent")
        block = tail[:length]
        slot = int.from_bytes(block[96:100], "little")
        # Exercise rollback before applying the unmodified block from the same head.
        if family == "fallback" and number == 1:
            reject_cases(engine, block, slot)
        # Derive the successor before parsing any expected state for this block.
        try:
            entries, digest = engine.step(block, slot)
        # Preserve the exact family and block on rejection.
        except ValueError as exc:
            raise ValueError(f"{path} {exc}") from exc
        data = json.loads(traces.checked(root, path + ".json", checks[path + ".json"]))
        compare(path, entries, digest, data["post_state"])
        transitionfacts.observe(reports, block, data["block"]["extrinsic"]["guarantees"])
        transitionfacts.verify_facts(engine, reports, slot)
        # Both supplied state envelopes are comparison evidence only.
        if traces.frame(raw, data, False)[0] != block or verify.snapshot(data["pre_state"]) != (prior, previous):
            raise ValueError(f"{path} framing mismatch")
    return steps


def main():
    """Run the pinned eight families from separate genesis states."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    # Require the state and binary manifests to identify the same revision.
    if traces.BINARY.keys() != sweep.FAMILIES.keys() or traces.examples.REVISION != verify.REVISION:
        raise ValueError("trace manifest drift")
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        engine = native(Path(tmp), args.root, "-O" + args.level)
        total = 0
        # Reset the header archive and computed state for each family.
        for family in sweep.FAMILIES:
            steps = family_steps(engine, args.root, family)
            total += steps
            print(f"{family} matched {steps} complete maps and roots", flush=True)
        # A truncated manifest cannot represent a successful full replay.
        if total != 1000:
            raise ValueError(f"incomplete replay with {total} steps")


# Importing the engine must not open the fixture oracle.
if __name__ == "__main__":
    main()
