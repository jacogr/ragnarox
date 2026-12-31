<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Loopback stream rules

The xllc client implements framing and stream policy from
[JAMNP-S v1](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md).
The [transport](transport/ABI.md) handles only authenticated links and
unframed byte ranges. This layer describes message counts independently
of available handlers. Reject requests with no enabled handler, no
applicable peer role or no budget before accepting any body.

## Protocol selection

Build names from the configured genesis header hash in wire order.
Bind the standard listener with ordinary and builder names in that
order. Use the negotiated index into this same immutable list. Only
outbound builders request index 1. This is a slot preference and
confers no privileges. Both names permit CE 133.

Use an independent listener with just the full-hash local name for
experimental evidence. Never retry under another profile. The following
local kinds each carry one initiator message and no response message.

| Kind | Body | Meaning |
| --- | --- | --- |
| 240 | RXAA1 | GP audit announcement |
| 241 | RXGV1 | Finality vote |
| 242 | RXGJ1 | Commit |
| 243 | RXGC1 | Catch-up |
| 244 | RXBI1 | Individual BEEFY evidence |
| 245 | RXBG1 | Aggregate BEEFY evidence |

Standard CE 144 is unsupported because its audit announcement differs
from the GP version used here. Local kinds never occur on a standard
connection. UP 0 is standard only.

## Incremental framing

1. The stream opener sends the kind once. Read that octet separately
   before handing the remainder of the first chunk to the frame reader.
   The responder starts directly with an LE32 length or FIN.
2. Keep a zeroed FrameInput and a separate FrameLimit per direction.
   Supply the body maximum appropriate to the next message and the
   remaining aggregate message and byte quotas. Include four bytes per
   message in the byte quota. Exclude the kind.
3. Call `@frame.prefix` until true, retaining the state across chunks.
   A false result needs more bytes. A refused length terminates parsing.
   Only acquire body storage after a successful charge. Keep that same
   disjoint buffer through every `@frame.body` call for this message.
   False means partial. A short buffer consumes no bytes on that call.
   Preserve any previous bytes if resizing. Complete even an empty body
   before processing the next prefix from the same reader.
4. Stage each outgoing body once with `@frame.write`. Set first only
   for the opener's first message. Keep the unaccepted suffix unchanged
   during partial sends and backpressure. Consume only reported bytes.
5. On incoming FIN require `@frame.finish`. A partial prefix or body
   fails the stream. Reset, stop and connection loss never count as FIN.

## Lifecycle

UP 0 requires a handshake in each direction before announcements from
that side. Track one Persistent record per standard connection. Only
the connection initiator opens the stream. Reset and stop any nonzero
handle returned by `@stream.replace`. A fresh link starts with no
record of IDs from the previous connection.

For CE, call `@stream.start` on the kind and record each complete
message once. Check request bodies and request FIN before sending any
reply. CE 140 needs one justification per requested shard in addition
to the shard list. Use the decoded count of 1 through 6,144 on the
request and zero on all other calls. Empty bodies count as messages.

Record each FIN separately, even on a side sending no messages. A
failed message or FIN check requires abandoning the exchange. Use
`@stream.abort` with the party that issued the reset or stop. On
connection loss the issuer is immaterial. Complete means both halves
finished in protocol order. Transport Acknowledged indicates receipt
only. Neither status substitutes for checking application data or
committing it to durable storage.

## Live channel

Use [link controls](link.xlls) to start each operation once. Poll
`@link.poll` until Connected and bind the actual peer and ALPN index
to the application context. Poll `@link.stream` until Stream, retaining
the stream ID for replacement ordering. Give `@channel.start` the local
handle. Supply the kind only for an outgoing stream.

Each [I/O step](io.xlls) makes at most one transport call. Pump every
endpoint once per round and let other streams advance when one returns
Pending. Here Pending means a message is incomplete. The channel tracks
any partial byte progress internally.

* Stage each body into a disjoint caller buffer once. Keep the same
  bytes until send returns Message. Finish only after the last send.
* Receive exposes Kind before reading a length on an incoming stream.
  Set the limit before the next poll. Size exposes the charged input
  size. Retain the body buffer until Message and keep the size separately
  because completion resets the parser. Zero-sized bodies still have
  a distinct Message step. An empty response has only Fin.
* A failed poll, Aborted or Lost retires the channel. The owner remains
  responsible for resetting or stopping unwanted halves and closing
  handles. Aborted identifies peer cancellation of a direction. Lost
  identifies connection loss. Neither can stand in for a FIN.

After building the [shared fixture](transport/ABI.md), run the signed
CE 141 bridge from the repository root with the same target directory.
Use the local shared library extension on macOS.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/network/live.py \
  "$CARGO_TARGET_DIR/release/librx_transport.so" \
  "$CARGO_TARGET_DIR/release/examples/identities"
```

This fixture runs two IPv6 loopback endpoints in one process. It checks
a signed body, changed signature and wrong authenticated sender for
Tiny and Full. The receiver waits for request FIN before calling the
inbox. Acceptance returns FIN and rejection resets the response half.
This is a channel test with a fixed local head. It does not import a
block or persist a chain.

## Paired endpoint fixture

[The fixture scheduler](../verification/network/pair.xlls) drives a
single link between two independently bound endpoints. Each iteration
pumps both sides and polls their current operations without additional
waits. It retains one UP 0 stream while serving sequential CE requests.
A harness guard stops after 200,000 rounds per operation. This is a
deterministic workload driver with one outstanding exchange per pair,
a 1 MiB per-body cap and no CE 140 handler. Reuse an endpoint across
links but serialize new inbound handshakes on that listener. Discard
the pair on a failed operation. Use separate listeners for local traffic.

The Python fixture passes completed messages to a handler only after
request FIN. Handler return values are a tuple of complete replies
or None for rejection. The peer key is the authenticated remote key
from that connection. A successful empty reply is an empty tuple. The
scheduler tests use opaque payloads to exercise I/O independently of
application validation, including a 768,000-byte body, an empty body
and a resumed UP stream. Build the [shared adapter](transport/ABI.md)
first, adjusting the library extension as above.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/network/pair.py \
  "$CARGO_TARGET_DIR/release/librx_transport.so" \
  "$CARGO_TARGET_DIR/release/examples/identities"
```
