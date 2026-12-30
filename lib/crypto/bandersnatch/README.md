<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Bandersnatch verification

[Gray Paper v0.8.1](../../../vendor/graypaper/text/bandersnatch.tex)
cites [draft 35](https://github.com/davxy/bandersnatch-vrf-spec/tree/26d0e2463a936fac5f3a77ece42821f50418c537).
The [pinned JAM vectors](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/safrole)
name [ark-vrf v0.6.0](https://github.com/davxy/ark-vrf/tree/dfb696dfb92425009af80dbbb403e647f6c9e3e4).
Use `suites::bandersnatch` (Bandersnatch-SHA512-ELL2-v1). Draft 35's
example uses an older Rust API. Git pins [vendor/ark-vrf](../../../vendor/ark-vrf)
at the vector revision. Cargo builds that checkout directly, checks the
exact version and locks its dependencies in [Cargo.lock](Cargo.lock).
See the [upstream MIT license](../../../vendor/ark-vrf/LICENSE). The Rust code here only
adapts serialization, setup, commitments and verification. It delegates
the cryptographic operations and output hash to upstream.

The uncompressed Zcash SRS is 590320 bytes with SHA-256
`1d7d27e4f5f3c6190989bea58803180d3e19f725a57069392a405ac78b233c7d`.
The vector file, draft 35 asset and ark-vrf Zcash asset match exactly.
Fetch the SRS with the pinned vectors. Both Python and Rust check its
digest. Rust additionally uses validated exact deserialization.
For any update, compare the specification revision, suite and SRS with
the new vectors. Update the submodule pin and the version in
[Cargo.toml](Cargo.toml) together, refresh the lockfile and repeat the
focused tests and profile and trace checks.

## Explicit build and smoke test

Run from the repository root with Rust 2024 edition support (tested with
rustc and cargo 1.99.0), clang and the local vector snapshot above.

```sh
make setup
cargo fetch --locked --manifest-path lib/crypto/bandersnatch/Cargo.toml
cargo build --offline --locked --release --manifest-path lib/crypto/bandersnatch/Cargo.toml --target-dir build/bandersnatch
python3 -B verification/crypto/bandercheck.py /path/to/jam-test-vectors
```

Only linked consumers need Rust. For verification bridges pass
`libraries=(bander.build(),)` to `verify.build_library` and call
`bander.initialize(lib, root, capacity)` on its returned library. This
resolves the initializer through the same instance that verifies proofs,
including on macOS where Cargo can copy the dynamic library. Keep the
linked build tree intact while loading the bridge. A missing dependency
fails linkage or loading. Normal `make check` needs no Rust build.

The [focused runner](../../../verification/crypto/bandercheck.py) links
the xllc wrappers at both optimization levels. It checks ticket scores and
commitments using supplied posterior keys, entropy and roots in four
isolated cases, including a null key and six keys in the full profile.
It verifies the first fuzzy block's fallback seal over its exact unsigned
header and its entropy proof over the seal output. It also checks cold
setup, changed SRS bytes, malformed widths and modified signed inputs.
This is component interoperability coverage. Slot selection, rotation and
admission belong to Safrole.

## Interface and ownership

Import `<rx-crypto:bandersnatch>` for the [checked byte views](../bandersnatch.xlls).
The C ABI returns byte 1 on success and 0 on failure. All pointers must
cover the declared extents for the duration of a call. Keep outputs
writable and disjoint from inputs. Empty variable slices may be null.
No foreign buffers are retained. Results are copied only on success.

- `@bander.init` validates the SRS on every call. It caches one immutable
  setup per profile for the lifetime of the loaded library. Capacity is 6
  for tiny and 1023 for full, independent of the current validator count.
- `@bander.commit` takes concatenated 32-byte public keys and writes a
  144-byte commitment. Unrepresentable keys become the upstream padding
  point in the same position, as required by the Gray Paper.
- `@bander.ring` takes a commitment, context and 784-byte proof. Auxiliary
  data is empty. Both ring operations require initialization.
- `@bander.thin` takes a 32-byte public key, context, message and 96-byte
  signature. It requires no SRS. Each verifier writes 32 bytes only on
  successful verification. Neither API exposes signing or key generation.
