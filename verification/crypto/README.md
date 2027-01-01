<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline Ed25519 verification

Ragnaröx imports `@ed25519.verify` from `<lib:crypto/ed25519>`.
Pass the public key, domain-prefixed message and signature in that order.
The [upstream verifier](../../vendor/xllc-lib/lib/crypto/ed25519.xlls)
checks the original encodings and canonical signature scalar with JAM's
cofactored ZIP 215 equation. Linux ARM64 uses a scalar projective loop.
Darwin ARM64 and x86-64 use packed arithmetic. See the [upstream notes
and license notices](../../vendor/xllc-lib/lib/crypto/README.md), including
[dalek](../../vendor/xllc-lib/lib/crypto/LICENSE-dalek) and
[TweetNaCl](../../vendor/xllc-lib/lib/crypto/UNLICENSE).

Run on merged `master` from the repository root. For conformance Rust builds the
independent reference only. The native library and its tests use xllc.

```sh
make setup
mkdir -p build/ed25519
curl -fsSL https://www.rfc-editor.org/rfc/rfc8032.txt -o build/ed25519/rfc8032.txt
cargo fetch --locked --manifest-path verification/crypto/oracle/Cargo.toml
cargo build --offline --locked --release --manifest-path verification/crypto/oracle/Cargo.toml --target-dir build/ed25519/target
python3 verification/crypto/conformance.py build/ed25519/rfc8032.txt build/ed25519/target/release/ragnarox-ed25519-oracle
```

The runner authenticates the RFC bytes and checks the five plain
[Ed25519 examples](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)
with message lengths 0, 1, 2, 1023 and 64. It extracts only the public key,
signature and message. Nine rejection cases per example exercise lengths,
changed messages and signatures, malformed points and noncanonical scalars.

The [Zebra 4.1.0 matrix](https://github.com/ZcashFoundation/ed25519-zebra/blob/d32cb08ea8557a0209f8b71082b59d9a63d3b212/tests/small_order.rs)
pairs eight canonical encodings with the first six noncanonical encodings
from the [upstream utility](https://github.com/ZcashFoundation/ed25519-zebra/blob/d32cb08ea8557a0209f8b71082b59d9a63d3b212/tests/util/mod.rs)
in both point positions. This gives 196 expected acceptances under
[ZIP 215](https://zips.z.cash/zip-0215). The oracle exports the canonical
encodings from the same curve25519-dalek version it uses internally.

The lockfile pins ed25519-zebra 4.1.0 (MIT OR Apache-2.0), crate
SHA-256 `0017d969298eec91e3db7a2985a8cab4df6341d86e6f3a6f5878b13fb7846bc9`,
and all dependencies. The host checks Zebra in release mode and Ragnaröx at
`-O0` and `-O3` against each expected verdict. The two native builds
use distinct library paths. No oracle result is an input to Ragnaröx.
