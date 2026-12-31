<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# BEEFY signature verification

Run `CARGO_TARGET_DIR="$PWD/build/bls" cargo test --locked --manifest-path lib/crypto/bls/Cargo.toml`.
This separate public verification library uses
[W3F BLS 0.3.4](https://github.com/w3f/bls/tree/6b8bf94ec8a34518dcae9210a5167bebd0d79289)
with TinyBLS381. The protocol caller supplies exactly 41 bytes. The
adapter splits them into `Message::new(b"jam_beefy", superpeak)` as in
the [public JAM fixture](https://github.com/JAMdotTech/py-jam-bls-bindings/blob/f56eaf50b98ecf5b865c0444581c71b1de9d383c/rust/src/lib.rs#L235-L273).
The library internally constructs its own transcript and ciphersuite
domain. Those internal bytes never appear in the protocol input.

Each public key has a 48-byte compressed G1 point followed by a 96-byte
compressed G2 point. Individual verification checks the basic signature
against G2 and the accompanying Chaum-Pedersen proof against G1.
Possession uses the library's separate NuggetBLSnCPPoP verifier with
SHA-256. Both signatures and possession proofs occupy 112 bytes. A
successful individual check does not enroll the key. A possession
proof alone conveys no position or roster identity. Signing stays
external.

## Reproducing the public fixtures

The two vectors in `src/tests.rs` use the exact public byte strings
`first aggregate seed` and `second aggregate seed`, in that order.
Use the [pinned JAM binding](https://github.com/JAMdotTech/py-jam-bls-bindings/tree/f56eaf50b98ecf5b865c0444581c71b1de9d383c)
with its W3F 0.1.9 backend. For each seed call `bls_public_impl` and
`bls_sign_impl` with context `jam_beefy` and data consisting of 32
octets of value 9. Use `bls_aggregate_impl` on those two key and
signature lists with that same context and data for the 48-byte
aggregate. Repeat the second signature with `$jam_beefy` for the
negative vector. These tests use public test data only.

For the additional possession field, use W3F 0.1.9 separately with
`E = TinyBLS381`. Create `SecretKey::<E>::from_seed(seed)` and the
corresponding `Keypair` with `secret.into_public()`. Call
`ProofOfPossessionGenerator::<E, Sha256, DoublePublicKey<E>, NuggetBLSnCPPoP<E>>::generate_pok`
on this test pair. Append its `to_bytes()` to the public key and
signature from the binding. The binding itself does not supply this
field.

The tests cross-check these specific vectors. The blst 0.3.17 check
uses the [W3F message framing](https://github.com/w3f/bls/blob/6b8bf94ec8a34518dcae9210a5167bebd0d79289/src/lib.rs#L286-L312)
and [hash-to-curve domain](https://github.com/w3f/bls/blob/6b8bf94ec8a34518dcae9210a5167bebd0d79289/src/engine.rs#L441-L452).
It checks the two compressed groups, the BLS components of both
signature types and the aggregate. Full proof transcripts are checked
by W3F. This evidence covers only the fixture formats and inputs above.

## Native bridge

From the repository root run
`CARGO_TARGET_DIR="$PWD/build/bls" cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml`.
Link the resulting `rx_bls` shared library explicitly with callers of
`rx-crypto:bls`. Supply readable immutable byte ranges for the call.
The wrapper checks exact widths before invoking the foreign functions.
They retain no pointers, return one on success and zero for a missing
pointer, verification failure or caught panic. The native checks remain
separate from the default test suite.

## Public test process

Build the example separately with the same Cargo build command plus
`--example public`. The resulting `build/bls/release/examples/public`
reads fixed records on stdin. Each request consists of a little-endian
u16 public test identity (0 through 1022) followed by the 41-byte
protocol message. Each response contains the 144-byte key, 112-byte
signature and 112-byte proof of possession in that order. Each identity
is derived from a public constant and its index. Anyone can reproduce
all these signatures. Never enroll these identities on a real network.
