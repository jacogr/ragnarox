# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent BEEFY packet framing and local association checks."""

import ctypes as c
from pathlib import Path
import subprocess
import tempfile

from registry import GENESIS, PINS, RELEASE, ROOT, View, build_library, digest, le, manifest, views

HERE = Path(__file__).resolve().parent


def exercise(lib, n):
    """Match independent public fixtures and test repeated superpeaks."""
    native = lib.rx_packet
    native.argtypes = [c.c_uint64, c.c_uint64, c.c_uint64, c.POINTER(View), c.c_void_p]
    native.restype = c.c_bool
    msg = b"jam_beefy" + bytes([9]) * 32
    request = le(0) + msg + le(1022) + msg
    reply = subprocess.check_output([RELEASE / "examples/public"], input=request)
    # Reject a changed response layout before slicing the two public identities.
    if len(reply) != 736:
        raise ValueError("unexpected public signer response")
    a, b = reply[:368], reply[368:]
    # blst 0.3.17 min_sig AggregateSignature::aggregate of both 48-byte
    # signature components in the public example, independently of W3F.
    agg = bytes.fromhex("85d42783140f660f47801ad7177fe311acf544c3190f36cc"
                        "33ad60d7ecb8c849ba33005296bc6016a784726ff991626c")
    keys = [a[:144]] + [bytes(144)] * (n - 2) + [b[:144]]
    auth = manifest(keys, [(0, a[:144], a[256:]), (n - 1, b[:144], b[256:])])
    header, root = digest(b"header"), digest(b"posterior")
    frame = GENESIS + header + root + digest(b"RXBR1" + b"".join(keys)) + msg
    single = b"RXBI1" + frame + le(1) + le(n - 1) + b[144:256]
    group = b"RXBG1" + frame + le(2) + le(0) + le(n - 1) + agg
    count = 0

    def check(ok, wire, *, source=auth, slots=3, dst=None, identity=header, posterior=root):
        """Require complete exact republication or unchanged output."""
        nonlocal count
        count += 1
        args = views(GENESIS, PINS[n], source, msg, wire, *keys, identity, posterior)
        out = (c.c_ubyte * 300)()
        length = len(wire) if dst is None else dst
        # The bridge republishes the complete verified statement only on success.
        if native(n, slots, length, args, out) != ok:
            raise AssertionError(f"status mismatch case {count}")
        want = wire.ljust(300, bytes(1)) if ok else bytes(300)
        # Compare the complete destination including the suffix.
        if bytes(out) != want:
            raise AssertionError(f"output mismatch case {count}")

    check(True, single, source=b"")
    check(False, group, source=b"")
    check(False, group, slots=1)
    check(False, group[:178] + le(0) + group[180:])
    # Mutation offsets cover every association, the message, positions and proof.
    for wire in (single, group):
        check(True, wire)
        check(True, wire)
        check(False, wire, dst=len(wire)-1)
        check(False, wire, slots=0)
        check(False, wire[:-1])
        check(False, wire + b"!")
        # Target each field independently, including the final signature byte.
        for offset in (0, 5, 37, 69, 101, 133, 173, 174, 176, len(wire)-1):
            changed = bytearray(wire)
            changed[offset] ^= 1
            check(False, bytes(changed))
        new_header, new_root = digest(b"later"), digest(b"new")
        check(False, wire, identity=new_header, posterior=new_root)
        # The same message and keys allow explicit association to another import.
        rebound = wire[:37] + new_header + new_root + wire[101:]
        check(True, rebound, identity=new_header, posterior=new_root)
        check(False, rebound)
    return count


def main():
    """Link the checked aggregate verifier into both packet bridges."""
    imports = [arg for name in ("types", "codecs", "beefy", "crypto", "storage", "merkle", "chain")
               for arg in ("-I", f"rx-{name}=" + {"crypto": "lib/crypto"}.get(name, name))]
    libs = [f"-L{RELEASE}", f"-Wl,-rpath,{RELEASE}", "-lrx_bls"]
    # Build separately to avoid loader reuse.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            lib = build_library(Path(directory), HERE / "packet.xlls", imports, level=level, libraries=libs)
            print(level, sum(exercise(lib, n) for n in (6, 1023)), "packet cases passed")


# Keep imports free of side effects.
if __name__ == "__main__":
    main()
