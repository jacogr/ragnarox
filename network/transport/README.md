<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Optional loopback QUIC adapter

[Google QUICHE](https://github.com/google/quiche) supplies QUIC and
BoringSSL for the [local multi-node harness](../LOOPBACK.md). The
[transport comparison](https://github.com/jacogr/ragnarox/issues/527)
records the alternatives and measurements. QUICHE lets the client
drive I/O directly and leaves room to reuse its HTTP support later.
See the [local ABI and conformance fixture](ABI.md) for xllc callers.

## Ownership

The xllc client selects allowed protocols, determines roles, owns the
node lifecycle and interprets stream kinds, length prefixes, messages
and chain state. The adapter handles TLS negotiation and transport I/O.
The C++ types stay inside this optional build. The client boundary
uses opaque handles, plain events, bounded byte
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
* Check the self-signature and validity interval of each configured leaf.
  Both directions require proof of key possession and an exact match
  against a configured leaf. Outbound admission also checks the intended
  peer. These local pin restrictions narrow the accepted peers beyond
  the network specification.
* Require a negotiated ALPN from the supplied list. Dial with just one
  protocol. The negotiated index and authenticated peer identify the
  connection. Neither field grants an on-chain role.

## Reproduce

From the repository root on macOS or Linux, use Git, curl, shasum, Python 3,
Clang with C++20 support and the platform build tools. Verification
also needs Node.js and IPv6 loopback UDP access.

```sh
make network-transport
make verify-network-transport
```

The [build script](build.sh) initializes the pinned `vendor/quiche`
submodule, checks the SHA-256 of Bazel 8.2.1 and stages the upstream
archive under `build/network/`. A shared file lock serializes staging,
linking and installation across transport and node targets.
The script adds our [target](target.bazel)
to the staged package to access QUICHE's private core target. The
upstream checkout stays untouched. The first build downloads and
compiles dependencies. Set `JOBS` to change the default of four jobs.
Both platforms produce `build/network/librx_transport.so`. The
verification target builds it as needed and runs the ABI and stream
checks at both optimization levels. Ordinary PR checks skip this build.

## Pull driver

Each endpoint owns a nonblocking IPv6 UDP socket. The calling thread
drives QUICHE, including timers and callbacks. For endpoints with
multiple configured peers we request a 4 MiB receive buffer to absorb
simultaneous flights. The OS may cap or refuse the request. Linux
reports the effective buffer including its accounting overhead.
No system limits change. See the [socket measurements](https://github.com/jacogr/ragnarox/issues/527#issuecomment-8254354612).

Start a link or bidirectional stream once
and retain its handle. Poll the handle to progress that same request.
A connection event identifies the peer, local index in the immutable
ALPN list and initiator. A stream event reports the full QUIC stream
ID. Only a live, authenticated link can start a stream.

Call `pump(0)` to advance socket and timer tasks without sleeping.
A positive argument permits a single endpoint-wide timer wait of up to
1,000 milliseconds plus scheduler overhead. Allocate that wait once per
iteration. Poll all handles without adding a wait per peer. Polls must
continue on both endpoints. The five-second accept and handshake
deadlines are separate from the pump budget. Each connection allows
32 bidirectional streams per direction and no unidirectional streams.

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
* Shutdown releases the socket and endpoint on the owning thread.
  Retire every handle from that endpoint.

## Offline sampler

See [transport sampling](SAMPLING.md) for the optional public loopback
workloads, raw measurements and separate ABI counters.
