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
CE 141 bridge from the repository root.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/network/live.py \
  "$PWD/build/network/librx_transport.so" \
  "$PWD/verification/network/identities.py"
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
first.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/network/pair.py \
  "$PWD/build/network/librx_transport.so" \
  "$PWD/verification/network/identities.py"
```

## Tiny UP 0 sessions

Allocate a zeroed [NetworkSession](session.xlls) in stable caller storage and
initialize its embedded [manager](CONNECTIVITY.md) on the standard
listener. Use a separate owner for local evidence. None of the following
calls opens a database or retains a view into the node's accepted state.

* Call `@network.session.snapshot` with the accepted chain and one scratch byte
  per entry before the first step. Refresh it after every durable change
  affecting finality or leaves. This copies the greeting for future streams.
* Pump the endpoint once per caller pass. Call `@network.session.step` with the
  monotonic time in milliseconds, local slot and work budget. Each turn
  visits one manager operation or one establishment, write or read phase.
  A nonzero budget alternates between link and stream work across calls.
  A failed step invalidates the owner. Shut down the endpoint and discard
  session storage. The slot is reserved for the node schedule.
* A zero token carries only progress and an absolute wake deadline. For
  a nonzero token, peer and body borrow the session until its next
  mutation. Do not retain, modify or pass these views to another thread.
  Copy anything the node needs before calling `@network.session.ack` with that
  token. Accept releases a structurally valid hint. Reject retires its
  stream on the next data turn. Defer retains the exact bytes for
  redelivery under the same token until timeout or stream loss. Never
  reenter the scheduler during a decision. A peer hint cannot authorize
  a state change or replace local finality.
* Only after signed import, execution and durable commit may the caller
  use `@network.session.announce` with a known descendant index. The return
  count covers idle, greeted grid streams that accepted a private copy.
  Busy neighbours retain their pending bytes. Refresh the snapshot
  separately so reconnects see all current leaves.

Each peer has one UP 0 stream and at most one candidate. The initiator
opens the stream. A replacement needs a greater client stream ID on
the same link. Parent replacement invalidates the old stream and its
token. The local body limit is 16 KiB, including up to 454 leaf hints
in a greeting. Pending opens, incomplete greetings, partial messages,
blocked writes and deferred decisions have five-second limits. A healthy
idle stream can wait indefinitely. The transport remains caller-driven.

After `make network-transport`, run the independent public fixture.

```sh
python3 -B verification/network/up.py build/network/librx_transport.so verification/network/identities.py
```

This checks all 18 directions of the six-validator grid. It uses
synthetic headers to isolate the stream protocol, including malformed
input, recovery, deferral, rejection and timeout. It performs no STF.

## Local evidence delivery

The [evidence session](evidence.xlls) uses a separate pinned loopback
endpoint. Start a zeroed, stable `%EvidenceSession` with
`@evidence.bind`. Supply exactly the local ALPN for the full selected
genesis. A standard endpoint, a different genesis or a list offering
fallback fails. Configure its embedded manager with the same validator
keys and the local evidence ports. Never copy a live owner.

Before the first pump, call `@manager.step` once per freshly started
manager with its configured remote count as the budget. This posts all
accept reservations before any socket consumes initial handshakes. Use
this order on both endpoints. Advance monotonic time even when idle so
a client arriving before the remote listener is ready can retry.

* Pump each endpoint separately and call `@evidence.step` with a bounded
  budget. It alternates link work with incoming and outgoing stream
  turns. It returns at most one complete request after FIN.
* `@evidence.generation` returns the reconciled, authenticated link
  handle or zero for an unavailable peer. A new nonzero value within
  this endpoint's lifetime lets the caller reschedule current evidence.
  Never persist this handle or infer the remote round from it.
* `@evidence.send` copies one nonempty body up to 64 KiB for kinds
  240 through 245. An unavailable link or occupied slot refuses admission.
  `@evidence.pending` reports local occupancy only. The caller retains
  responsibility for retry and for its own safety records.
* Treat incoming bytes as untrusted. Check the authenticated sender,
  domain, signatures and application context before acting. Release
  a token with `@evidence.ack`. Accept sends an empty response FIN,
  Reject closes the stream, and Defer retains the same bytes and token
  under the original deadline. Neither FIN nor queue retirement proves
  that a vote counted or that a block finalized.
* `@evidence.cancel` schedules outbound retirement. It cannot retract
  already delivered bytes. Queued work and incoming streams have
  five-second deadlines. An idle incoming reservation waits for a stream.
  Connection replacement discards old work. Shut down the dedicated
  endpoint and discard its session together.

After building the provider, run the opt-in check.

```sh
python3 -B verification/network/evidence.py build/network/librx_transport.so verification/network/identities.py
```

The exercise uses public Tiny pins and opaque test packets. It checks
profile refusal, admission order, retry, cancellation, timeout, link
loss and concurrent UP 0 traffic. It does not validate consensus.

### Confirming local delivery

Capture `@evidence.ticket` immediately after a successful send. Keep
the exact signed bytes until the outcome is resolved. Once
`@evidence.pending` is false, check `@evidence.accepted` with that peer
and ticket before submitting any other kind to this peer. Only a
validated empty response FIN on the original authenticated generation
counts. Cancel, timeout, reset, disconnection and superseded tickets
cannot satisfy this test. Never compare tickets across session owners.

Accept at the receiver only after durable admission or confirmation of
an exact durable duplicate. If a target is missing, defer under the
original deadline while retrieving it. A response can be lost after
commit. Keep earlier votes deliverable across phase changes, bound
pending records and attempts, and retry the original bytes without
signing again. The transport does no automatic retransmission at the
application level. Durable admission remains a receiver responsibility.

The local exercise models this with two retained packets per directed
pair and at most two attempts each. It uses separately signed test
statements and an in-memory admission table. It checks lost receipts,
late FIN after cancellation, delayed targets, replacement links and
progress of other peers. Signed consensus and durable replay have
their own [loopback exercise](LOOPBACK.md).
