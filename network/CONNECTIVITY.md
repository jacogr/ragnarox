<!--
Copyright (c) 2026, 2027 ragnarox contributors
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

## Public loopback exercise

Follow the [loopback setup](LOOPBACK.md) for the adapter and public
identities. From the repository root run

```sh
python3 -B verification/network/topology.py "$RX_ADAPTER" "$RX_IDENTITIES"
```

Six Tiny validators establish all 15 links and open nine UP 0 streams.
They relay a synthetic child of their initial anchor. Two negative
cases hold the old grid with either grace or finalization missing.
With both satisfied, a seventh key joins the union of the three
rosters. The fixture keeps the original connections, adds six and
checks a new announcement over all 15 required streams.

Separate pairs exercise opposite-direction dials and retention of
the preferred connection. A guest with the builder suffix holds the
only reserved slot while another builder tries to claim it. Python
checks 144 directed Tiny relations and six Full position examples
against the xllc decisions at each optimization level.

The schedule, rosters and accepted history are synthetic. Announcement
bodies exercise structural parsing and routing. The fixture neither
validates block signatures nor runs consensus. It uses public identity
pins, fixed listener mappings and simulated elapsed slots. It does
not discover peers or run a production connection manager.

## Caller-driven Tiny manager

[manager.xlls](manager.xlls) owns link handles for one standard listener.
The node owns the zero-initialized `%Manager` and separate `%Endpoint`.
Bind the endpoint with the standard protocol at index zero and the same
public identity pins. Keep local evidence on its own endpoint. Neither
endpoint requires a runtime helper process.

1. Call `@manager.init` once with the local Ed25519 key and a distinct
   `%PeerPin` key and loopback port per configured remote. It copies at
   most 18 pins, enough for three disjoint Tiny validator sets.
2. Call `@manager.start` with the selected durable epoch and ordered
   previous, active and pending sets. Safrole pending in C(4) supplies
   the next epoch. C(7) stages candidates for a later rotation.
   Every remote in these sets needs
   a pin and matching ::1 metadata. When the public genesis has empty
   metadata, the node supplies a separate fixture view with the configured
   listener bytes. Never rewrite a posterior or learn a port from a peer.
   Calls consume the views synchronously. Key, position or destination
   errors leave the prior policy intact.
3. Pump the endpoint once with zero wait per caller pass. Pass monotonic
   milliseconds and a turn budget to `@manager.step`. Each turn examines
   one accept, live link or outbound operation. It can start, poll or
   close one handle and close one displaced link. A call visits at most
   one round (54 turns) and returns at most one copied change. Reuse
   the cursor on the next pass. Idle wakeups are capped at 10 ms.
   Unpublished outbound attempts expire after five seconds. Failed
   attempts and lost links have a 250 ms local retry delay. A failed
   step requires endpoint shutdown.
4. Consume every `%PeerEvent` before advancing. Zero old and new handles
   mean no change. Discard child state for a displaced old handle.
   A nonzero handle identifies the current connection for the copied
   peer key. Equal nonzero handles indicate a changed UP 0 obligation.
   Use `@manager.disconnect` with the exact key and handle to retire a
   misbehaving peer and discard its streams. A stale request fails.
5. Call `@manager.transition` with the new pinned snapshot, accepted
   chain and epoch block after grace and finalization. Policy changes
   together and the scheduler reconciles live links on their next turns.
   Continue to enforce current roles on each message. On process exit
   shut down the endpoint and discard the manager, including pending work.

Run the independent seven-listener exercise after `make network-transport`.

```sh
python3 -B verification/network/manager.py build/network/librx_transport.so verification/network/identities.py
```

The exercise uses public keys and synthetic accepted epochs. It checks
bounded starts, a deliberately stalled listener, crossed dials, peer
loss, reconnects, stale handles and a change of validator membership.
It covers link scheduling only. The node remains responsible for
validating the state that authorizes each roster.

## Idle reconnect exercise

After building the pinned Google QUICHE provider, run the opt-in timer
check with public Tiny identities.

```sh
python3 -B verification/network/idle.py build/network/librx_transport.so verification/network/identities.py
```

[Both roles](transport/engine.inc) offer a 30-second idle timeout.
Ordinary dials leave client keepalive disabled. At the pinned revision
QUICHE uses the lower nonzero timeout and adjusts the client deadline
down by one second and the server deadline up by three seconds.
A peer close can arrive before either local deadline. Pumping a socket
without exchanging packets does not keep the connection alive.

The test waits at least 35 real seconds per level. It records when
each manager first loses its original peer handles. It requires a
complete replacement mesh, all 18 new grid greetings with updated
leaves and delivery of a new announcement. A synthetic known sibling
outside the selected path must fail `@network.session.reply`. The
caller rejects only that request token while a different peer fetches
the selected child. No link may change during those two requests.
A quiet startup can therefore overlap the first block with reconnects.
Refresh snapshots on accepted changes and consume new greetings even
if no announcement arrived.

## Maintained validator links

The signed Tiny driver opts its standard manager into
[RequiredDial](transport/ABI.md#commands-and-replies). Both keys must
belong to the active validator union, including off-grid pairs. The
pinned QUICHE client schedules a PING after 15 seconds of inactivity.
Normal traffic and retransmission processing take precedence. Roster
removal cancels a pending dial or closes its parent through the existing
manager turns. Closing the engine releases its alarms. Equal-preference
duplicates still lose to a live incumbent.

Plain listeners, recovery probes, builders and the separate local evidence
profile retain ordinary idle behavior. Keepalive can prevent an idle gap
between client and server retirement. It cannot restore a lost peer or
retry a pending query. Keep pumping both endpoints and respect the original
exchange deadline.

Run the additional controls with the same provider and public identities.

```sh
python3 -B verification/network/manager.py build/network/librx_transport.so verification/network/identities.py --maintain
python3 -B verification/network/idle.py build/network/librx_transport.so verification/network/identities.py --maintain
```

The manager control repeats crossed dials, stale closes and roster changes.
The idle control requests a page in both directions on one off-grid pair
after 30 seconds. All 30 directed handles must survive at least 35 seconds,
including the pairs with no application traffic.

## Crossed dials in two standalone processes

Generate the [public Tiny configurations](../node/README.md#build-and-exercise)
and build a separate unsigned native listener for each optimization level.
The crossed-dial diagnostic uses the ordinary archive and leaves the
signed stall fixture below on its own build path.

```sh
for level in 0 3; do
    tools/native-xllc build node/main.xlls -O"$level" -Dnode_cross --emit=obj -o build/node.o
    bash network/transport/build.sh node
    cp build/ragnarox "build/crossed-$level"
    python3 -B verification/node/crossed.py "build/crossed-$level" build/public-tiny
done
make node
```

The controller starts validators zero and one with separate native
archives. After manager startup it waits through the five-second dial
delay. Both owners must report an outstanding outbound handle before
either pumps its socket. Only the diagnostic build reads scheduling
commands from stdin and writes binary records around the ready line.

The controller computes the preferred initiator from the two public
keys. Both owners must receive UP 0 greetings on complementary roles.
At least one must report closing the authenticated loser. Its peer can
observe remote loss before polling that handshake. Handles are local
to each process.

Only then does each owner send a fresh CE 128 query for genesis. Each
recipient checks the exact request on its retained generation before
the listener rejects it as usual. This checks continued delivery on the
winning link. Signed block import and fork choice use the separate
[public signing panel](../node/PANEL.md). The ordinary six-node grid
uses neither the barrier nor these probes.

## Stalled CE 128 donor

Use the [ordinary stopped restart panel](../node/PANEL.md) and its
slot-two copy of validator five. Only the recovery-only image may open
disposable copies of these mixed-age archives. Never resume signing
from these copies.

```sh
export XLLC="$PWD/build/xllc"
for level in 0 3; do
    tools/native-xllc build node/main.xlls -O"$level" -Dnode_public_tiny -Dnode_recovery_only -Dnode_stall --emit=obj -o build/node-public-tiny.o
    bash network/transport/build.sh node public-tiny
    python3 -B verification/node/stall.py build/ragnarox build/panel --level "$level"
done
make node-public-tiny
```

Validator one defers an authenticated request from five without
extending the five-second deadline. Five stays online throughout. With
no alternate, five must stay at slot two. In the fresh case, three
joins after retirement and must supply a verified page that brings
five to the same signed history and finalized slot eleven.

In the early case, three must deliver its UP 0 anchor while the walk
is busy. Five must retry once on that same generation at retirement,
without another greeting or announcement, and finalize slot eleven.
Two more cases stop a donor after the early anchor. Stopping validator one
must trigger recovery before timeout. Stopping validator three must
leave validator five at slot two without a retry.

Only the first different authenticated source for the exact initial
target can be retained. The retry checks current membership and
connection generation and skips already known blocks. Success, an
invalid response or a consumed attempt clears the candidate. A staged
suffix still follows its original peer and bounded continuation policy.

The controller observes for ten seconds after retirement, checks all
six histories and verifies local signing records before and after each
case. Three processes at most run concurrently.

Each JSON result includes receiver events in order. Their fields are
monotonic milliseconds, event number, local connection handle, peer
index and target hash. Events 1 and 2 mark idle and busy greetings,
3 the donor's deferred request, 4 an empty walk retiring, 5 a checked
page, 6 an announcement and 7 a queued fetch. Compare handles only
within one owner.
