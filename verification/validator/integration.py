# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline signed guarantee through audit verification at both native levels."""

import ctypes as c
from hashlib import blake2b
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "verification" / name) for name in ("audit", "crypto")]
import bander
from bandercheck import View, verify, views
from guard import JudgmentGuard
from edkeys import ed25519
from fixture import fixture, proof


ExternalJudge = c.CFUNCTYPE(c.c_bool, c.c_uint64, c.c_void_p, c.c_void_p, c.c_uint64, c.c_void_p)


def digest(data):
    """Use the Gray Paper's 32-byte output width."""
    return blake2b(data, digest_size=32).digest()


def envelope(n, data, parent, sibling=False):
    """Encode the assurance-only block independently of the native codecs."""
    bits = b"\x02" + bytes(n // 3 // 8)
    count = 2 * (n // 3) + 1
    _, sigs = ed25519(count + int(sibling), b"jam_available" + digest(parent + bits))
    prefix = b"\x05" if n == 6 else b"\x82\xab"
    first = int(sibling)
    items = b"".join(bits + i.to_bytes(2, "little") + sigs[i * 64:(i + 1) * 64]
                     for i in range(first, first + count))
    header = data["header"]
    root = digest(digest(bytes(1)) * 3 + digest(prefix + items) + digest(bytes(3)))
    # The sibling includes a different set of active assurers at the same slot.
    if sibling:
        author = int.from_bytes(header[102:104], "little")
        unsigned = header[:64] + root + header[96:-96]
        seal, _ = proof(author, data["seal_context"], unsigned)
        header = unsigned + seal
    # The original fixture pins the independent commitment for both profiles.
    elif header[64:96] != root:
        raise ValueError("unexpected assurance commitment")
    return header + bytes(3) + prefix + items + bytes(3)


def exercise(fn, n, data):
    """Sign the canonical report only after the native producer emits it."""
    header = data["header"]
    parent = b"\x55" * 32
    keys, _ = ed25519(n, b"")
    out = c.create_string_buffer(431)
    fields = [keys, data["keys"], parent]
    guard = JudgmentGuard()
    assurances = []
    refused = []
    errors = []

    @ExternalJudge
    def sign(index, key_ptr, msg_ptr, length, dst):
        """Check local availability and share judgment reservations across siblings."""
        # Python exceptions cannot propagate safely through the native callback.
        try:
            key = c.string_at(key_ptr, 32)
            msg = c.string_at(msg_ptr, length)
            # Reject an index mismatch before any provider can sign.
            if index >= n or key != keys[index * 32:(index + 1) * 32]:
                raise ValueError("unregistered signing identity")
            # Sign exactly one local availability claim over the known assignment.
            if msg.startswith(b"jam_available"):
                expected = b"jam_available" + digest(parent + b"\x02" + bytes(n // 3 // 8))
                # Reject wrong coverage, wrong local identity and repeated requests.
                if msg != expected or index != 0 or assurances:
                    raise ValueError("unexpected assurance request")
                assurances.append(msg)
                signature = ed25519(1, msg)[1]
                c.memmove(dst, signature, 64)
                return True
            signature = guard.sign(key, msg, lambda m: ed25519(1, m, first=index))
            # The second view requests the opposite sign for this same report.
            if signature is None:
                refused.append((index, msg))
                return False
            c.memmove(dst, signature, 64)
            return True
        # Preserve unexpected failures separately from expected guard refusals.
        except Exception as error:
            errors.append(error)
            return False

    # The first call does not need a signer.
    if not fn(n, views(*fields, *([b""] * 14)), out, sign):
        raise ValueError(f"failed to compute report for {n}")
    report = out.raw
    expected = {
        6: "735655a25fa5aba4d19629a16a622a5caecc689e34da4ef55262004dc8e9b8a5",
        1023: "b6a4aae1b70a2225983e150bb0f739e1745b05875780c21b9819a9a69541202b",
    }
    # Pin the report identity shared by both compiler configurations.
    if digest(report).hex() != expected[n]:
        raise ValueError(f"changed report for {n}")
    message = b"jam_guarantee" + digest(report)
    _, signatures = ed25519(n, message)
    author = int.from_bytes(header[102:104], "little")
    key = data["keys"][32 * author:32 * (author + 1)]
    auditor = 0 if n == 6 else 6
    vrf, _ = proof(auditor, b"jam_audit" + data["entropy"])
    fields.extend([message, signatures, envelope(n, data, parent), key, vrf])
    member = b"\x01\x00" + digest(report) + digest(header)
    initial = ed25519(auditor + 1, b"jam_announce\x00" + member)[1][-64:]
    later = 2 if n == 6 else 85
    draw, _ = proof(later, b"jam_audit" + data["entropy"] + digest(report) + bytes([1]))
    addition = ed25519(later + 1, b"jam_announce\x01" + member)[1][-64:]
    fields.extend([initial, draw, addition, digest(header), b"", envelope(n, data, parent, sibling=True)])
    positive = b"jam_valid" + digest(report)
    fields.extend([positive, b"", b""])
    # Replay with independent signatures and the sealed availability block.
    if not fn(n, views(*fields), out, sign):
        raise ValueError(f"failed signed verification for {n}")
    # Change one byte inside the 36-byte refinement output, keeping the
    # package and authenticated erasure root identical.
    wrong = report[:400] + bytes([report[400] ^ 1]) + report[401:]
    pair = (1, 5) if n == 6 else (528, 741)
    _, bad = ed25519(n, b"jam_guarantee" + digest(wrong))
    credentials = b"".join(i.to_bytes(2, "little") + bad[i * 64:(i + 1) * 64] for i in pair)
    fields[12] = wrong + (5).to_bytes(4, "little") + bytes([2]) + credentials
    member = b"\x01\x00" + digest(wrong) + digest(header)
    fields[8] = ed25519(auditor + 1, b"jam_announce\x00" + member)[1][-64:]
    fields[14] = b"jam_invalid" + digest(wrong)
    # Peers exclude the local auditor. Only the guard may ask for that signature.
    others = 2 * (n // 3) - auditor
    fields[15] = (ed25519(auditor, fields[14])[1] + bytes(64)
                  + ed25519(others, fields[14], first=auditor + 1)[1])
    fields[16] = b"".join(sorted(keys[i * 32:(i + 1) * 32] for i in pair))
    # The incorrect report still has two authentic guarantors.
    if not fn(n, views(*fields), out, sign):
        raise ValueError(f"failed negative verification for {n}")
    expected_refusals = [(later, b"jam_invalid" + digest(report)),
                         (auditor, b"jam_valid" + digest(wrong))]
    # A provider exception must never count as a successful guard test.
    if errors or len(assurances) != 1 or refused != expected_refusals:
        raise ValueError((errors, refused, len(assurances)))
    print(n, digest(report).hex())


def main():
    """Link the pinned verifier into isolated native images."""
    lib = bander.build()
    cases = {n: fixture(n) for n in (6, 1023)}
    modules = ("assurance", "audit", "guarantee", "work", "stf", "types", "codecs", "lib/crypto",
               "pvm", "erasure", "merkle")
    roots = [x for path in modules for x in ("-I", f"rx-{Path(path).name}={path}")]
    # Test each native compiler configuration with the same sealed headers.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            image = verify.build_library(Path(directory), HERE / "bridge.xlls", roots,
                                         level=level, libraries=(lib,))
            fn = image.rx_validator
            fn.argtypes = [c.c_uint64, c.POINTER(View), c.c_void_p, ExternalJudge]
            fn.restype = c.c_bool
            # Run both population sizes.
            for n, data in cases.items():
                exercise(fn, n, data)
            print(level, "signed validator integration passed")


# Avoid building fixtures on import.
if __name__ == "__main__":
    main()
