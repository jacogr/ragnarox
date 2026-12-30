# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public synthetic Ed25519 fixtures for offline validator verification only."""

import subprocess

# The deterministic seeds are public test data. Node's signing implementation
# is independent of the xllc verifier. Only public keys and signatures leave it.
_PROVIDER = r"""
const { createPrivateKey, createPublicKey, sign } = require("node:crypto");
const message = require("node:fs").readFileSync(0);
const count = Number(process.argv[1]);
const first = Number(process.argv[2]);
const keys = [];
const signatures = [];
// Follow the Tiny and Full index convention in verification/audit.
for (let i = first; i < first + count; ++i) {
    const seed = Buffer.alloc(32, i + 1);
    // Preserve the six Tiny keys and extend the set without wrapping a byte.
    if (i >= 6) {
        // Repeat the one-based little-endian index across the seed.
        for (let j = 0; j < seed.length; j += 4) {
            seed.writeUInt32LE(i + 1, j);
        }
    }
    const key = createPrivateKey({
        key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
        type: "pkcs8", format: "der"
    });
    keys.push(createPublicKey(key).export({ type: "spki", format: "der" }).subarray(-32));
    signatures.push(sign(null, message, key));
}
process.stdout.write(Buffer.concat([...keys, ...signatures]));
"""


def ed25519(count, message, *, first=0):
    """Return packed 32-byte public keys and 64-byte signatures starting at first."""
    # Permit prefixes for single-signer and threshold fixtures.
    if type(first) is not int or type(count) is not int or not 0 <= first <= first + count <= 1023:
        raise ValueError("expected 0 to 1023 public fixture keys")
    data = subprocess.run(
        ["node", "-e", _PROVIDER, str(count), str(first)], input=message, stdout=subprocess.PIPE, check=True
    ).stdout
    # Reject truncated output before exposing either span.
    if len(data) != count * 96:
        raise ValueError("unexpected Ed25519 fixture length")
    return data[:count * 32], data[count * 32:]
