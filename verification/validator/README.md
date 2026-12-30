<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Public validator fixtures

Run `python3 -B verification/validator/test_edkeys.py` with Node.js on
`PATH`. No package install or network access is needed.

`edkeys.ed25519(count, message)` signs the exact bytes with Node's Ed25519
implementation. It returns two byte strings in validator order, one with
32-byte public keys and one with 64-byte signatures. Each covers indices
zero through `count - 1`. The caller supplies the signing domain.

These deterministic test seeds are public. Keep them out of node key
storage. The first six indices repeat the one-based index byte 32 times.
The remaining indices repeat its four-byte little-endian encoding eight
times. Tiny and Full therefore share the same first six validator keys.
