# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build externally sealed public fixtures and reimport through the signed STF."""

import argparse
import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(1, str(ROOT / "verification/chain"))
from signed import block, digest, commitment, genesis, fixture, proof, ed25519, key, native
from signed import View, views, bander, verify


def linked(directory, root, level, n, *, durable=False):
    """Use a separate linked image for unsigned construction."""
    paths = ("author", "chain", "stf", "types", "codecs", "lib/crypto", "merkle", "pvm")
    imports = [x for path in paths for x in ("-I", f"rx-{Path(path).name}={path}")]
    imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
    libraries = (bander.build(),)
    # Only the durable fixture imports the native archive owner.
    if durable:
        imports.extend(["-Dauthor_store", "-I", "rx-storage=storage", "-I", f"rx-fixture={HERE}"])
    lib = verify.build_library(directory, HERE / "assemble.xlls", imports,
                               level=level, libraries=libraries)
    bander.initialize(lib, root, n)
    fn = lib.rx_assemble
    fn.argtypes = [c.c_bool, c.c_uint32, c.c_uint64, c.c_uint64, c.POINTER(View), c.c_void_p, c.c_void_p]
    fn.restype = c.c_uint64
    return (fn, lib) if durable else fn


def propose(fn, engine, n, slot, public, index, entries=b"", *, negatives=False, guard=None):
    """Test-only external responses with an injected clock and exact parent."""
    header = engine.headers[0]
    fields = [header, digest(header), engine.root, public]
    fields += [engine.state[key(i)] for i in (4, 5, 6, 7, 8, 9, 11)]
    fields += [entries, b"", b"", b""]
    out = c.create_string_buffer(131072)

    def call(phase, parts, seconds=slot * 6, *, owner=None):
        """Rebuild from the immutable snapshot at each provider boundary."""
        size = fn(n == 1023, slot, seconds, phase, views(*parts), out, owner)
        return out.raw[:size]

    def request(phase):
        """Fail if the proposed request has no valid response."""
        data = call(phase, fields)
        # A zero length is the native rejection sentinel.
        if not data:
            raise ValueError(f"proposal phase {phase} failed at slot {slot}")
        return data

    # A proposal one second early cannot trigger even a VRF request.
    if call(0, fields, slot * 6 - 1):
        raise ValueError("early proposal")
    # Rank and authenticate unordered network entries before assembly.
    if entries:
        fields[11] = request(4)
    domain = request(0)
    fields[12], output = proof(index, domain)
    entropy = request(1)
    # Check the precise binding outside the native implementation.
    if entropy != b"jam_entropy" + output:
        raise ValueError("entropy domain mismatch")
    fields[13], _ = proof(index, entropy)
    message = request(2)
    # Two independent commitments must head every signing request.
    if message[:64] != fields[1] + fields[2]:
        raise ValueError("parent mismatch")
    # A durable fixture controls whether the signing boundary can be crossed.
    if guard is not None:
        return guard(call, fields, index, domain, message)
    fields[14], _ = proof(index, domain, message)
    wire = request(3)
    # The exact signed bytes must prefix the block.
    if not wire.startswith(message + fields[14]):
        raise ValueError("changed signing message")
    # Reject damaged identity, state slot, provider proofs and seal separately.
    if negatives:
        # Probe each field at its earliest rejection phase so a later check cannot mask a missed validation.
        for i, phase in [(0, 0), (1, 0), (3, 0), (10, 0), (12, 1), (13, 2), (14, 3)]:
            changed = fields.copy()
            value = fields[i]
            changed[i] = bytes([value[0] ^ 1]) + value[1:]
            # No invalid response should reach the next phase.
            if call(phase, changed):
                raise ValueError(f"accepted altered field {i}")
    return wire


def exercise(fn, engine, n, keys, ed, ticket):
    """Compare the whole block against the independent Python encoder."""
    state, context, _ = genesis(n, ticket, keys, ed)
    header = bytes(297)
    root = engine.start(header, state)
    wire = propose(fn, engine, n, 1, keys[32:64], 1, negatives=True)
    # Every empty component, marker and proof has an independent encoding.
    if wire != block(header, root, 1, context):
        raise ValueError("wire mismatch")
    after, actual = engine.step(wire, 1)
    # Rebuild from every entry of the returned snapshot.
    if actual != commitment(list(after.items())):
        raise ValueError("posterior root mismatch")


def main():
    """Run one capacity per process with public test identities."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("profile", choices=["tiny", "full"])
    args = parser.parse_args()
    n = 6 if args.profile == "tiny" else 1023
    keys = fixture(n)["keys"]
    ed, _ = ed25519(n, b"")
    # Rebuild both images for each optimization level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            (out / "author").mkdir()
            fn = linked(out / "author", args.root, level, n)
            engine = native(out, args.root, level, full=n == 1023)
            # Exercise each schedule from independent initial state.
            for ticket in (False, True):
                exercise(fn, engine, n, keys, ed, ticket)
            print(level, n, "assembly and signed import passed")


# Avoid provider calls on import.
if __name__ == "__main__":
    main()
