<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Validator connectivity

The reference policy follows the [required connectivity and grid rules in
JAMNP-S v1](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#required-connectivity).
Callers supply authenticated Ed25519 keys and pinned, ordered previous,
current and next rosters. A connection by itself grants no authority.

## Epoch changes and announcements

Keep the old rosters and their announcement grid together until
`@peers.transition` succeeds. Supply a known block in the new epoch on
the finalized branch. This covers the first block even when the epoch
begins with empty slots. Count grace from the start of the epoch. Tiny
requires one elapsed slot, Full requires twenty. Use the actual epoch
number and accepted chain, never a peer's finality hint. Switch both
the required links and UP 0 decisions at the same boundary.

`@peers.relation` uses each epoch's own population. Every validator in
the union needs a link to every other validator. Neighbours in the same
epoch share a row or column at width floor(sqrt(V)). Across epochs
they share an index. A repeated key across epochs can establish several
relationships. Ambiguous positions of either endpoint within an epoch
are refused. A connected outsider participates in UP 0 as well.

The connection initiator opens UP 0 when required. Send the finalized
anchor and all local leaves in both directions. Use `@peers.forward`
for accepted descendants, resolving the peer's hints against local
history first. A known child covers its ancestors. Each peer still
requires its own validation of a received block. A hint changes no
local finality or fork choice.

## Local connection policy

Compare public keys in unsigned lexicographic byte order as in GP
notation. Flip the preference if the high bits of their last octets
differ. The preferred side may dial immediately. After a local
five-second timeout the other side may also dial. Track disconnection
time monotonically and suppress repeated starts while dialing. For
crossed links retain the connection opened by the preferred side.
On an equal preference retain the incumbent. Retire the losing handle
and any streams belonging to it. Ignore late close events from that
handle after replacement.

The first 18 bytes of a validator's 128-byte metadata contain IPv6 and
a little-endian port. Test dialing is restricted to literal ::1 and
the configured port for the pinned peer. The builder suffix requests
a reserved guest slot. A builder may use ordinary space when reserved
capacity is full. Validator links have independent capacity. Account
for remaining slots on admission and return them on close. Neither
guest class changes CE 133 permissions.
