# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public test fixtures generated outside the implementation under test."""

from functools import cache
from hashlib import blake2b
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXTRINSIC = {
    6: "b3dc885d31a6d26d8319a5191ce5748cd7f7881e8ce1127c4ccc3a575f6761a6",
    1023: "35b66deb12bdae7b44faba2c44b79ef6b208ed13d2b1ba49c7cf2e784dc80972",
}


@cache
def prover():
    """Compile the public fixture generator against the exact locked dependency."""
    target = ROOT / "build/bandersnatch"
    manifest = ROOT / "lib/crypto/bandersnatch/Cargo.toml"
    log = subprocess.check_output(["cargo", "build", "--release", "--offline", "--locked",
                                   "--manifest-path", manifest, "--target-dir", target,
                                   "--message-format=json"], cwd=ROOT, text=True)
    # Use Cargo's reported artifact even if older builds remain on disk.
    artifacts = (json.loads(row) for row in log.splitlines())
    lib, = [Path(f) for a in artifacts if a.get("target", {}).get("name") == "ark_vrf"
            for f in a["filenames"] if f.endswith(".rlib")]
    path = target / "audit-fixture"
    subprocess.run(["rustc", "--edition=2024", "-O", HERE / "prover.rs", "--extern",
                    f"ark_vrf={lib}", "-L", f"dependency={lib.parent}", "-o", path], check=True)
    return path


def proof(index, context, message=b""):
    """Generate an upstream Thin signature and its 32-byte VRF output."""
    data = subprocess.check_output([prover(), str(index), str(len(context))], input=context + message)
    # Require both serialized objects and a complete output.
    if len(data) != 128:
        raise ValueError("unexpected proof length")
    return data[:96], data[96:]


def fixture(n):
    """Build slot six with zero fallback seed and an assurance-only extrinsic."""
    xt = bytes.fromhex(EXTRINSIC[n])
    keys = subprocess.check_output([prover(), str(n)])
    seed = bytes(32)
    seal_context = b"jam_fallback_seal" + seed
    slot = (6).to_bytes(4, "little")
    author = int.from_bytes(blake2b(seed + slot, digest_size=32).digest()[:4], "little") % n
    # The seal output depends on the VRF context, independently of the message.
    _, output = proof(author, seal_context)
    vrf, entropy = proof(author, b"jam_entropy" + output)
    unsigned = b"\x55" * 32 + bytes(32) + xt + slot + bytes(2) + author.to_bytes(2, "little") + vrf + bytes(1)
    seal, verified = proof(author, seal_context, unsigned)
    # Do not publish the header if its entropy used a different output.
    if verified != output or len(keys) != 32 * n:
        raise ValueError("inconsistent audit fixture")
    proofs = b"".join(proof(i, b"jam_audit" + entropy)[0] for i in range(6))
    return dict(header=unsigned + seal, keys=keys, entropy=entropy, seal_context=seal_context, proofs=proofs)
