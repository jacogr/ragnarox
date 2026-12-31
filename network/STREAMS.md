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
