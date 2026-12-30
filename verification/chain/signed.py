# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Select signed forks after independent state-root and seal verification."""

import argparse
import ctypes as c
from hashlib import blake2b
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / x) for x in ("stf", "audit", "validator", "crypto")]
from fixture import fixture, proof
from edkeys import ed25519
from blockreplay import native, key, verify, bander
from bandercheck import View, views


def digest(data):
    """Match the 32-byte JAM hash width."""
    return blake2b(data, digest_size=32).digest()


def commitment(entries, depth=0):
    """Independently implement merklization.tex for the small chapter map."""
    # The empty subtree has an all-zero identity.
    if not entries:
        return bytes(32)
    # A single record ends the path even when part of its key remains.
    if len(entries) == 1:
        k, value = entries[0]
        # Embedded values encode their length in the low six bits.
        if len(value) <= 32:
            return digest(bytes([128 + len(value)]) + k + value.ljust(32, bytes(1)))
        return digest(bytes([192]) + k + digest(value))
    mask = 128 >> (depth % 8)
    left = commitment([(k, v) for k, v in entries if not k[depth // 8] & mask], depth + 1)
    right = commitment([(k, v) for k, v in entries if k[depth // 8] & mask], depth + 1)
    return digest(bytes([left[0] & 127]) + left[1:] + right)


def genesis(n, ticket, bander_keys, ed):
    """Supply the 16 agreed initial chapters with no work or service accounts."""
    cores = n // 3
    epoch = 12 if n == 6 else 600
    size = bytes([6]) if n == 6 else bytes([131, 255])
    keys = size + b"".join(bander_keys[32 * i:32 * (i + 1)] + ed[32 * i:32 * (i + 1)] + bytes(272) for i in range(n))
    context = b"jam_ticket_seal" + bytes(33) if ticket else b"jam_fallback_seal" + bytes(32)
    # The synthetic genesis schedule only exercises slots one through three.
    items = []
    # Public validators with indices one, two and three author their respective slots.
    for i in range(4):
        items.append(proof(i, context)[1] + bytes(1) if ticket else bander_keys[32 * i:32 * (i + 1)])
    schedule = b"".join(items) + items[0] * (epoch - len(items))
    safrole = keys + bytes(144) + bytes([int(not ticket)]) + schedule + bytes(1)
    activity = (size + bytes(6 * n)) * 2 + bytes(8 * cores + 1)
    chapters = [bytes(cores), bytes(2560 * cores), bytes(2), safrole, bytes(4), bytes(128),
                keys, keys, keys, bytes(cores), bytes(4), bytes(13 + 4 * cores),
                activity, bytes(epoch), bytes(epoch), bytes(1)]
    return {key(i + 1): v for i, v in enumerate(chapters)}, context, len(keys) + 145


def block(parent, root, slot, context):
    """Produce the signed empty block from its exact parent and prior root."""
    extrinsic = digest(digest(bytes(1)) * 4 + digest(bytes(3)))
    _, seal = proof(slot, context)
    vrf, _ = proof(slot, b"jam_entropy" + seal)
    unsigned = (digest(parent) + root + extrinsic + slot.to_bytes(4, "little")
                + bytes(2) + slot.to_bytes(2, "little") + vrf + bytes(1))
    signature, output = proof(slot, context, unsigned)
    # An inconsistent prover response must not enter even fixture storage.
    if seal != output:
        raise ValueError("inconsistent seal output")
    return unsigned + signature + bytes(7)


def exercise(engine, fn, n, ticket, bander_keys, ed):
    """Preserve each parent while deriving the two signed paths independently."""
    state, context, offset = genesis(n, ticket, bander_keys, ed)
    header = bytes(297)
    before = engine.start(header, state)
    # Compare every computed trie with a second implementation.
    if before != commitment(list(state.items())):
        raise ValueError("genesis root mismatch")
    fields = [header, before, bander_keys, bytes(32)]
    # Restart at genesis for the sibling, retaining all accepted output bytes.
    for first in (1, 2):
        engine.start(header, state)
        # Both parents reach slot three, creating a verified equivocation.
        for slot in (first, 3):
            wire = block(engine.headers[0], engine.root, slot, context)
            # A damaged signature must not advance any retained parent state.
            if first == slot == 1:
                previous = engine.root, tuple(engine.headers), engine.state.copy()
                bad = wire[:-8] + bytes([wire[-8] ^ 1]) + wire[-7:]
                # The last seal octet precedes the seven empty component counts.
                try:
                    engine.step(bad, slot)
                # Rejection must preserve the entire parent, including ancestry.
                except ValueError:
                    # Check all three engine commitments even when admission fails.
                    if previous != (engine.root, tuple(engine.headers), engine.state):
                        raise ValueError("failed transition changed parent")
                # A signature mutation can never authenticate this fixture.
                else:
                    raise ValueError("accepted wrong seal")
            after, root = engine.step(wire, slot)
            # Derive the target from the entire posterior map.
            if root != commitment(list(after.items())):
                raise ValueError("posterior root mismatch")
            # No availability or execution history can arise on these empty chains.
            if any(after[key(i)] != state[key(i)] for i in (10, 14, 15)):
                raise ValueError("unexpected work history")
            contest = after[key(4)]
            width = 32 if contest[offset - 1] else 33
            start = offset + slot * width
            fields.extend([engine.headers[0], root, contest[start:start + width]])
    # The native bridge independently opens each sealed audit view.
    if not fn(n, ticket, views(*fields)):
        raise ValueError("fork selection failed")
    # B names A's actual posterior state. The signed header alone is insufficient.
    wrong = fields.copy()
    wrong[5] = before
    # Reject the altered binding even though the four headers remain intact.
    if fn(n, ticket, views(*wrong)):
        raise ValueError("accepted substituted parent root")
    print(n, "ticket" if ticket else "fallback", "signed forks passed")


def main():
    """Use a separate process per setup capacity."""
    parser = argparse.ArgumentParser()
    parser.add_argument("vectors", type=Path)
    parser.add_argument("profile", choices=["tiny", "full"])
    args = parser.parse_args()
    full = args.profile == "full"
    n = 1023 if full else 6
    bander_keys = fixture(n)["keys"]
    ed, _ = ed25519(n, b"")
    paths = ("chain", "types", "audit", "stf", "codecs", "lib/crypto")
    imports = [x for path in paths for x in ("-I", f"rx-{Path(path).name}={path}")]
    # Compile a separate image for each optimization level.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            engine = native(out, args.vectors, level, full=full)
            forks = out / "forks"
            forks.mkdir()
            image = verify.build_library(forks, HERE / "forks.xlls", imports,
                                         level=level, libraries=(bander.build(),))
            fn = image.rx_forks
            fn.argtypes = [c.c_uint64, c.c_bool, c.POINTER(View)]
            fn.restype = c.c_bool
            # Verify both schedule classes against the same parent identities.
            for ticket in (False, True):
                exercise(engine, fn, n, ticket, bander_keys, ed)
            print(level, "passed")


# Keep compilation and fixture generation out of imports.
if __name__ == "__main__":
    main()
