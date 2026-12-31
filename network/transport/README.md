<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Optional loopback QUIC adapter

This is the initial local test transport for [#473](https://github.com/jacogr/ragnarox/issues/473).
Quinn and Tokio are temporary, private implementation dependencies.
[#527](https://github.com/jacogr/ragnarox/issues/527) tracks replacement
and conformance. The first increment exercises authenticated connections
inside the adapter. The caller interface and streams follow separately.

## Ownership

The xllc client selects allowed protocols, determines roles, owns the
node lifecycle and interprets stream kinds, length prefixes, messages
and chain state. The adapter handles TLS negotiation and transport I/O.
Keep Rust runtime and provider types inside this optional build. The
client boundary will use opaque handles, plain events, bounded byte
transfers, explicit backpressure and shutdown.

## Local identity and trust

The [JAMNP-S handshake](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#encryption-and-handshake)
uses TLS 1.3 and Ed25519 certificates. Reproduce the test leaves using
the same public Tiny seeds as [the validator fixtures](../../verification/validator/edkeys.py).
Anyone can recreate these identities. Never use them outside a local test.

* Bind only IPv6 loopback. Reject non-loopback destinations, migration
  and unlisted keys. Disable early data and TLS session resumption.
* On configuration, check both signature identifiers, the subject
  public key and the sole DNS alternative name. Derive the name from
  the key by emitting ASCII `e` and 52 low-five-bit-first digits from
  the little-endian integer. The final digit uses just the high bit.
* Both directions require normal rustls certificate verification against
  configured test roots. Compare the authenticated leaf byte for byte
  with the validated pins before returning a link. Outbound admission
  also checks the intended peer. These local pin restrictions narrow
  the accepted peers beyond the network specification.
* Require a negotiated ALPN from the supplied list. Dial with just one
  protocol. The negotiated index and authenticated peer identify the
  connection. Neither field grants an on-chain role.

## Reproduce

From the repository root with Rust, a C toolchain and local UDP access:

```sh
git submodule update --init --checkout vendor/quinn
export CARGO_TARGET_DIR="$PWD/build/network473/target"
cargo test --locked --manifest-path network/transport/Cargo.toml
cargo test --release --locked --manifest-path network/transport/Cargo.toml
```

[Quinn](https://github.com/quinn-rs/quinn/tree/8192ed399a26a6e8f0aba43d10ec8badaa5b905e)
is pinned with quinn-proto 0.11.19. Cargo locks the other dependencies,
including rustls with AWS-LC and test-only rcgen. The upstream protocol
crate emits a deprecation warning for rustls `read_hs`. This limited
harness makes no production deployment or public interoperability claim.
