<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Optional loopback QUIC adapter

This is the initial local test transport for [#473](https://github.com/jacogr/ragnarox/issues/473).
Quinn and Tokio are temporary, private implementation dependencies.
[#527](https://github.com/jacogr/ragnarox/issues/527) tracks replacement
and conformance. The first increment exercises authenticated connections
inside the adapter. The pull driver adds bounded bidirectional streams.
See the [local ABI and conformance fixture](ABI.md) for xllc callers.

## Ownership

The xllc client selects allowed protocols, determines roles, owns the
node lifecycle and interprets stream kinds, length prefixes, messages
and chain state. The adapter handles TLS negotiation and transport I/O.
Keep Rust runtime and provider types inside this optional build. The
client boundary uses opaque handles, plain events, bounded byte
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

## Pull driver

`pull.rs` keeps a private current-thread runtime per endpoint. There is
no background worker pool. Start a link or bidirectional stream once
and retain its handle. Poll the handle to progress that same request.
A connection event identifies the peer, local index in the immutable
ALPN list and initiator. A stream event reports the full QUIC stream
ID. Only a live, authenticated link can start a stream.

Call `pump(0)` to advance socket and timer tasks without sleeping.
A positive argument permits a single endpoint-wide timer wait of up to
1,000 milliseconds plus scheduler overhead. Allocate that wait once per
iteration. Poll all handles without adding a wait per peer. Polls must
continue on both endpoints. Handshake and accept timeouts are separate
from the pump budget.

* Pending transfers consume zero bytes. Data reports a positive prefix
  count up to 16,384. Keep the unaccepted send suffix and offer it
  again. Only the returned receive prefix is valid. Empty buffers are
  refused. The adapter retains no caller buffer after a poll.
* FIN ends the incoming half. Finish the outgoing half independently.
  Reset abandons transmission and Stop asks the peer to stop sending.
  Their peer events carry the application code. Sending and checking
  send completion are separate. Acknowledged indicates transport
  receipt only after a successful local Finish. A peer Reset or Stop
  remains visible on repeated receive or send-completion polls. Local
  Stop makes subsequent reads fail. Local Reset makes send-completion
  polls fail. Neither cancellation can become a clean completion.
  Closed signals connection loss. Error includes invalid
  handles and invalid operations.
* Hold at most 64 link and 256 stream handles per endpoint, counting
  pending operations. These are local harness limits. IDs increase
  across both kinds and are never reused within an endpoint. Closing a
  handle invalidates it and cancels pending work. Closing a link also
  invalidates its streams. Release finished stream handles explicitly.
  Reset or stop unwanted transfers before dropping their handles.
* Dropping the driver closes the endpoint and allows up to 100 ms for
  shutdown before releasing the private runtime. The caller must retire
  every handle from that endpoint.

## Offline sampler

See [transport sampling](SAMPLING.md) for the optional public loopback
workloads, raw measurements and separate ABI counters.
