<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Validator message bodies

Use the [JAMNP-S v1 profile](https://github.com/jacogr/ragnarox/issues/473#issuecomment-8244165950)
with the pinned Gray Paper v0.8.1. These xllc entry points consume and
produce complete message bodies. The stream owner checks the negotiated
profile, direction, peer role, stream kind, message order, size and
termination. It owns the single length prefix. Discard provisional
results on reset, incomplete input or unexpected messages. Keep caller
scratch disjoint from immutable inputs and discard scratch on failure.

## CE 131 and 132 tickets

Use the [pinned two-hop profile](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L304-L349).
Each request contains a single 789-byte body. The LE32 epoch of
use precedes a one-byte attempt and the 784-byte proof. Forward the
original entry unchanged. Both endpoints check the profile, known
slot, current and pending rosters, pending commitment and η₂.
Stop or reset if finality leaves this context uncertain. Initialize
the [pinned verifier](../verification/crypto/README.md) for the setup
capacity independently of the size of the pending set.

The standard format specifies attempts 0 and 1. Enforce that
restriction and [GP eligibility](../types/config.xlls) together.
Tiny with six pending validators permits attempts 0 through 3 in
blocks. A higher attempt cannot travel on this profile. Preserve
it unchanged for local authoring and block import.

Use `@ticket.route` to verify an entry and choose its proxy.
Interpret the final four output bytes as an unsigned big-endian
word modulo the **pending** population. Use `@ticket.write` or
`@ticket.read` with sender and recipient keys in stream direction.
The receiver retains the body while using the returned entry.
Connection membership cannot identify a private ring signer.

- CE 131 sends from a pending member to the selected proxy. Skip
  this hop when the generator is the proxy. Schedule it
  `max(floor(E/60), 1)` slots after applying connectivity changes.
- CE 132 sends from the proxy to current members. Delay forwarding
  until `max(floor(E/20), 1)` slots after those changes and space
  deliveries through the first half of the lottery period. Stop
  forwarding a ticket after finalized inclusion.

These are caller scheduling responsibilities. Relay does not rank
tickets, open the submission window or modify the accumulator.

Prepare the public [signed authoring fixtures](../verification/author/)
and run `python3 -B verification/network/relay.py tiny` or
`python3 -B verification/network/relay.py full` on merged master.
Both optimization levels use the same public proofs for the two
relay hops and the signed contest. Check the proxy independently
from the producer output and rotate the current validator set
separately. The Tiny contest includes a genuine higher attempt
that must remain eligible for block import.

## CE 141 assurance distribution

[CE 141](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L678-L698)
carries a 32-byte parent, one bit per configured core in increasing
order with zero high padding, and a 64-byte Ed25519 signature. Use
`@ce141.size(cfg)` to require exactly 97 bytes on Tiny or 139 on Full
before accepting a body. There is no validator position or count on
the wire. The assurer sends one message and finishes. The receiving
validator finishes without a reply.

1. Supply an [assurance head](../assurance/README.md) from the accepted
   local parent. Use its prior keys and assignments surviving judgments
   even when the new author set differs. Route to possible posterior
   authors about two seconds before the slot. At an epoch boundary their
   routing switches one slot before the assurer set switches.
2. After durable release, call `@ce141.write(head, local, item, dst)`
   with the local authenticated Ed25519 identity. Keep the returned
   prefix of the caller buffer stable until consumed. Publication still
   requires the normal custody and signer checks.
3. Call `@ce141.read(head, peer, body)` with the authenticated remote
   Ed25519 identity. Retain the immutable body while using the result.
   Both operations require a unique match in the prior roster and use
   the same admission checks as `@assurance.collect`. A forwarder cannot
   supply an alternative signer position. Collect accepted statements
   together to reject duplicates and recheck at block admission.

[Body tests](../tests/network/assurance.xlls) use independently encoded
public fixtures from `verification/validator/edkeys.py`. For each profile
sign with `ed25519(1, message, first=V-1)`. The message is ASCII
`jam_available` followed by Python hashlib BLAKE2b-256 over a zero
parent and the fixed-width little-endian bitmap with only bit C-1 set.

## Shard requests

CE 137 and CE 138 requests consist of the erasure root and a little-endian u16
[assigned index](../work/AVAILABILITY.md#assigned-shard-coordinates).
Require 34 bytes. Select a current-format custody target from trusted
history. Use `@shard.request.write` to prepare a request and
`@shard.request.read` to compare it with that target before serving.
The owner is the CE 137 requester or the CE 138 responder. Use the
authenticated connection key for a remote owner and the configured
identity for a local owner. Check the other party's role separately.
A local policy may throttle or decline non-validator audit requests.

## CE 139 and CE 140 segment shards

Use the [segment shard protocol](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L600-L652).
`@row.query` and `@row.requests` preserve the order of up to 6,144
requests across all roots and shard indices. Row indices include
proof pages. Match each group to its historical custody target and
authenticated owner. A validator position may map to a different
shard index.

Use `@row.append` for each occurrence in a single packed body. Discard
the entire staged response on failure. For CE 139 consume the packed
reply with `@row.unproven` and require an empty reader at the end.
The cells still need reconstruction and verification against the
import commitments. Retry inconsistent reconstructions with CE 140.

For CE 140 follow the packed body with one separate `@ce140.proof`
message per occurrence, including repeats. `@ce140.read` checks the
outer proof, bundle digest and inner path against the original erasure
root. Allocate separate proof storage per retained shard. Keep the
request and all reply bodies alive. Require the exact message count,
an exhausted packed reader and clean completion before publishing.

## CE 138 audit shard

For each authenticated responder derive `@ce138.target` from the same
historical assignment. Use kind 138 with `@network.session.audit`. After
admitting the requesting peer, use `@ce138.serve` to reopen custody and
stage both frames with `@network.session.answer`. Serving depends on an
open custody obligation, independently of the export retention deadline.
Tiny restricts its listeners to configured peers. The protocol also allows
non-validator recovery. A shard request alone proves no audit assignment.

Copy both complete bodies before releasing a session event. Keep these
bytes and a separate trace for each accepted position through recovery.
Pass the original request and earlier accepted shards to `@ce138.accept`.
It rejects duplicate coordinates. Recover with `@recovery.bundle` only
at threshold, then repeat the same historical evaluation as for CE 147.

After a single request and its FIN, the responder sends exactly two
[JAMNP-S bodies](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L557-L582)
and finishes. Require the exact audit width from `@distribution.layout`
and cap the second body at 427 bytes before allocation. The latter is
a top-down trace of at most ten tagged siblings. Each digest takes
33 bytes including tag zero. A raw pair takes 65 bytes with tag one.
Only subtrees of size two or three can contribute a raw sibling, so
there are at most two. A final tag zero and segment column root follow.
The empty column also has this final field.

- Call `@ce138.reply` with freshly recovered custody and serialize
  serving against changes. Keep the custody and justification buffer
  alive through the last write. A completed audit cannot authorize a
  reply once all holds are closed.
- Call `@ce138.read` on both messages with the requested target and
  authenticated responder. Keep both messages and a separate
  `%ShardTrace` per response immutable through recovery. Use distinct verified
  shards for [bundle recovery](../work/AVAILABILITY.md#audit-recovery).
  Discard malformed replies and retry another eligible owner.

## CE 136 and 147 retrieval

These streams have one request body and one response body with
clean FIN on each side. Check peer roles, local history and serving
rights first. Pass the original request and the exact response to
the same function at each end. The server checks its locally selected
object before sending any bytes. The client supplies its own requested
digest. The returned views borrow immutable input and caller scratch.

- [CE 136](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L487-L505)
  uses a 32-byte work-report hash. Prioritize auditors that reported
  a negative judgment. Bound the reply to 65,536 bytes locally. This
  accommodates the 49,152-byte output budget, at most 16 digest records
  and all bounded metadata. `@ce136.report` checks the digest and
  consumes one complete report under the specified profile. Provide
  space for 16 work digests. Check the report against local history
  before using any associated judgment.
- [CE 147](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L580-L597)
  uses a 32-byte erasure root. Require exactly the unpadded length
  from the accepted report, at most 13,904,950 bytes. Use
  `@ce147.bundle` with the report and [bundle scratch](../work/PROOFS.md).
  The package digest covers only the prefix. Extrinsics and proven
  imports follow. A direct response carries no erasure proof.
  Supply the original bytes as `%AuditEvidence.direct` to
  [audit evaluation](../audit/evaluation.xlls) for execution and full
  report comparison. On failure use CE 138 recovery. A failed direct
  response alone cannot establish an invalid work report.

### Live Tiny bundle retrieval

Use the prior assignment for the exact core and the signer roster from
the original guarantee rotation. On both ends call `@ce147.source` with
the accepted audit block and the authenticated server key. It checks
the credential position and stages the canonical report in caller
scratch. Keep this history pinned for the exchange. Recheck it before
using a response after any local head change.

* Call `@network.session.audit` with the peer, kind 147 and the 32-byte
  erasure root. One outgoing slot per peer is shared with CE 128 and 129.
* The guarantor checks the incoming root and retained bytes with
  `@ce147.bundle`. Pass the complete bundle and an empty proof to
  `@network.session.answer`. The session copies it before returning.
  Reject unavailable or mismatched requests. The live Tiny limit is
  256 KiB. Larger bundles require a different retrieval path.
* Wait for the single response frame and FIN. Compare the peer and
  retained request to the original assignment. Check the returned body
  with `@ce147.bundle` before accepting it. Copy the bytes before releasing
  the event and supply them to `@audit.evaluate` with the canonical report
  and exact historical service view. A successful transfer alone supplies
  neither an audit decision nor evidence of shard custody.

The [listener exercise](../verification/network/up.py) uses opaque bytes
to check limits, reset and reuse. The [signed fixture](LOOPBACK.md)
describes the separate checks for execution and custody.

## CE 137 distribution

Derive both roles with `@ce137.target` from the admitted assignment,
assurer roster and original signer roster. Use `@network.session.audit`
with kind 137. For the zero-export branch, `@ce137.distribute` rebuilds
the distribution from the checked package and bundle. Stage all three
frames with `@network.session.column`, including the empty middle frame.

After FIN, call `@ce137.attach` with the exact request, retained parent
and a monotonic custody clock. Before signing or releasing an assurance,
call `@ce137.reopen` with that same origin. A committed absence returns
false and allows retrieval. Only true authorizes using the returned view.
On any error, withhold the assurance. The view borrows the storage scratch
and must be consumed before it is reused.

The authenticated assurer sends the shared request and finishes.
Select an authorized guarantor and historical distribution separately.
The reply has exactly [three messages](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L523-L555)
followed by FIN. Use the accepted report and `@distribution.layout`
to bound every message before allocation.

1. The audit chunk occupies exactly `auditWidth` bytes.
2. All export chunks followed by proof-page chunks occupy
   `rows * segmentWidth` bytes. Empty exports still require this
   second message, with an empty body.
3. The tagged outer trace uses at most 394 bytes and ends before
   the segment column root. The receiver reconstructs that root.

Call `@ce137.reply` with the authorized recipient key, request,
original verified distribution and separate staging buffers for
the second and third messages. The first borrows the distribution.
Hold every source until the transport consumes its bytes.

Call `@ce137.read` with the local recipient identity. Provide one
`%RowTrace` and one `%CustodyRow` per row. The receiver builds the
balanced tree once, sharing sibling views between paths. Each split
stores its digest in the first slot of the right child. Each row
then passes through the ordinary custody proof verifier. Empty
columns use a zero root. Keep the three messages, accepted target,
`%ColumnTrace` and both slot arrays alive and immutable for the
returned column. Discard all scratch after failure. Verify completion
of both stream directions before [attaching custody](../storage/README.md#archival-availability).

## CE 148 direct segment requests

Use the [direct segment protocol](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L653-L675).
Give `@ce148.request` the ordered import keys. Adjacent occurrences
of one segments root share a counted group. There is no outer count.
`@ce148.keys` accepts up to 3,072 occurrences in total and borrows
roots from the body. Keep each occurrence, including repeats.

The two reply bodies contain the segments in order and one counted
proof per segment. `@ce148.reply` verifies local evidence before
publication. `@ce148.read` checks the same keys, payload and paths
before returning verified imports. Each result still borrows the
root bytes from the original key, even though its descriptor is
copied. Keep that backing storage, both reply bodies and the supplied
scratch alive with the result. A failed direct fetch can be retried
using segment shards from assurers.

## Receiving CE 141

Publish the exact 97-byte Tiny statement with `@network.session.audit`
and kind 141. Check the historical parent, attester and signed body before
accepting delivery. Keep the durable reservation through reconnects until
the matching FIN receipt. A receipt records transport completion only.

Use one zero-initialized `%AssuranceInbox` per immutable
`%AssuranceHead`. Assign the head and disjoint, stable `items` and
`storage` arrays. Allocate one `%Assurance` and one `%AssuranceData`
per prior position to accept the entire set. A smaller capacity can
reject a new signer. Rebuild the inbox on any head change.

Call `@inbox.assurance` with the authenticated key and sole body after
request FIN. It copies verified bits and signature before publishing
the item. The transport may reuse the message and key immediately.
An exact duplicate succeeds without incrementing the count. A different
statement from that position fails and leaves the first in place.

Before authoring, `@inbox.collect` verifies and sorts the retained items
into disjoint caller slots. The output borrows the inbox storage.
This collection alone establishes neither custody nor availability.

## CE 145 judgment publication

For a Tiny listener, use `@network.session.audit` with kind 145 and a
nonempty encoded publication of at most 2048 bytes. Admit it before
accepting the event. The sender receives its retained publication with an
empty response only after the remote FIN. Release that receipt separately.
If the lane closes without a receipt, retry the same journaled statement.
Use the separate local evidence profile for the CE 240 announcement.

The single [judgment message](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L787-L828)
contains concatenated rows without a batch prefix. Bound the local
batch to 1,023 rows of at most 306 bytes each. A positive row uses 103
bytes. A negative adds the exact 137 or 203 bytes after the accepted
guarantee's work report, including the slot, credential count and
ordered signatures. Supply disjoint output storage to `@ce145.write`.
Discard the entire staged message on failure.

Require FIN and a complete successful `@ce145.read` before using
any row. Parsed rows borrow the frame and remain untrusted. Resolve
each report independently, fetching missing reports with CE 136.
Select the supporting suffix with `@ce145.support` from the exact
guarantee in locally accepted history. Use the epoch of the prior validator
set from availability history,
the associated core and the original accepted guarantee suffix for
`@ce145.verify`. Never derive the expected suffix from the incoming
judgment. The audit signature authenticates the report hash in the
valid or invalid domain. Neither epoch nor supporting evidence is
signed by that auditor.

Keep missing history pending without changing the observation log.
Forwarding can change the authenticated transport identity. Verify
the signer at its original position. Pass only verified votes to
`@observations.vote`. Repeated or conflicting votes and progression
to a dispute follow the [audit policy](../audit/README.md).

## Local audit additions

Use CE 240 only on the separately negotiated local profile. No
standard CE 144 stream can carry this version of the GP signed
statement. One RXAA1 message represents one signed addition. Require
request FIN and exact consumption before applying it. Authenticate
and authorize the peer separately from the original auditor.

| Field | Bytes |
| --- | ---: |
| ASCII RXAA1 | 5 |
| Accepted sealed header hash | 32 |
| Prior validator position, LE16 | 2 |
| Tranche | 1 |
| Reason count, LE16 | 2 |
| Initial proof for tranche zero, otherwise each reason in order | variable |
| Ed25519 signature on the GP announcement | 64 |

Tranche zero requires zero reasons and one 96-byte Bandersnatch proof.
Recompute the complete set from the draw. Later tranches carry zero
to 341 reasons. Each has a LE16 core and LE16 witness count. A zero
count requires a verified negative judgment in the recipient's log.
Otherwise supply that many LE16 positions followed by the 96-byte
report-specific proof. Require distinct authenticated commitments
from the preceding tranche. The proof and positions support the duty.
The signature covers the GP statement reconstructed from the entire
set, including its report digests and header identity. Witness
positions alone cannot prove absence of a timely vote.

Enforce 731,892 bytes per body at most, with at most 1,023 positions
per reason. A first-tranche message occupies 202 bytes. Supply a
disjoint reason array and aligned witness slots to `@rxaa.accept`.
The parser retains no views into the frame or scratch. Maintain
one [observation log](../audit/README.md) per block. A missing
dependency requires local verification before retrying.

Use `@rxaa.write` for newly signed local additions. It rechecks
selection against the current log. Preserve the original body for
relaying after independent acceptance. A delayed positive can change
local selection while an earlier remote addition remains valid.

## Signed report branch

Prepare the [signed replay inputs](../storage/README.md) under
`build/conformance`, then build the optional storage and
[public BEEFY example](../lib/crypto/bls/README.md).

```sh
make storage-sqlite
CARGO_TARGET_DIR="$PWD/build/bls" cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --example public
python3 -B verification/network/reportbranch.py --profile tiny
python3 -B verification/network/reportbranch.py --profile full
```

These public identities are for local testing only. Configure the
genesis header with the commitment to all 19 records, including a
service with its preimage and lookup history. The fallback schedule
uses authors one through three. Slot one establishes an anchor.
Slot two uses the imported chapters and the three service records
to execute one package without imports or exports on core one.
Two members of the actual rotation sign the resulting report.
Slot three includes a quorum of ordered assurance extrinsics.
Standalone replay supplies public test signatures locally. A node
can instead pass the admitted extrinsic rows to `next_block`.

At each optimization level the driver checks the full trie with a
second implementation, reopens SQLite at genesis and each slot,
and resumes from the restored map and headers. It compares the
executed report identity with the signed guarantee. This exercise
covers one configured branch. Peer delivery and custody require
the separate loopback driver.

## Local delivery callbacks

After preparing the [report branch](#signed-report-branch), run
`python3 -B verification/network/delivery.py`. This callback test
uses one signed Tiny replay and six distinct SQLite files at each
optimization level. It delivers complete messages without a transport.
The separate loopback driver supplies authenticated peer keys, checks
the profile, frames each body and reports both FIN events.

Use one application per node. Call `imported` after the transition
and durable restore. Slots one and two establish the local package
and signed assignment. Use `produced` on guarantors zero and three.
On this branch a CE 137 reply includes an empty segment frame. After
checking the reply against its request, store the complete verified
column with an obligation for the slot-two parent. Reopen custody
before requesting and releasing each CE 141 statement. The configured
slot-three author collects the five ordered rows.

The simulated clock is fixed at second 18. The slot-three child
retires the assurance inbox while keeping the parent assignment for
CE 138. Validator five reconstructs the original package from three
distinct parity columns served from fresh database reads. This
fixture has no exports, resizing or authorization changes. It does
not schedule retention expiry.

## Tiny audit observations

The same callback test continues through availability. Sequential
imports supply the slot-one historical service map, slot-two assignment
and slot-three signed block. The test rechecks the seal, entropy,
credential bytes and assurance release before opening the initial
tranche. A discontinuous import clears the historical context. A
repeated notification of the selected head retains the observations.

Validators zero through four fetch the bundle directly from a guarantor
over CE 147. Validator five uses CE 138 recovery. Each judgment requires
successful historical execution and a verified public signature. The
local CE 240 carries the complete initial announcement. CE 145 carries
one standard judgment. The transport authenticates the forwarder and
selects the profile. The native verifier checks the original signer.

Pass `observations()` to the chain selector while keeping its bytes
alive for the call. Nine opening fields precede at most six distinct
announcements and twelve signed votes, including conflicting signs.
Replay each candidate addition before committing it. A duplicate
does not consume another slot. The test checks the positive threshold
on the fifth distinct vote. It exercises only the initial tranche
in epoch zero with one available report. The observation log lives
in memory and requires replay after restart.

## Local BEEFY evidence

Use one `EvidenceFlow` per initialized Tiny consensus coordinator.
The two local streams carry one packet each, CE 244 for RXBI1 and
CE 245 for RXBG1. Require the local profile, authenticated transport
and clean completion in each direction. The peer may relay a packet.
The signed positions come from the verified evidence.

Start at the configured genesis. Call `activate()` to traverse the
durable finalized path in order. Each target requires a checked
posterior and one completed reservation per signer. Reopening the
coordinator and activating again retrieves earlier releases without
asking the signer for another signature. The public provider runs
synchronously with a five-second timeout. Keep a single writer.
This fixture bounds the path and each service map to 32 entries.

Use `request(244, peer, target=...)` for a specific activated hash
or omit the target for the latest one. A receiving node rechecks the
finalized position, enrollment and packet. A CE 245 request combines
only retained individual shares for the chosen target. Keep each
verified aggregate by its ordered signer set. Never add overlapping
groups to infer coverage. Received evidence is volatile. Reacquire
it after restart.

Only the domain and superpeak are signed. Local checks associate
the packet with this genesis, block, state and roster. Repeated
superpeaks under the same key can share valid signatures. See the
[packet contract](../beefy/EVIDENCE.md) for the exact limits.

Prepare the [loopback prerequisites](LOOPBACK.md). Run
`python3 -B verification/network/evidencecheck.py "$RX_ADAPTER" "$RX_IDENTITIES"`.
Three of the six finalized nodes release individual packets for
the earliest and latest positions. Another peer verifies and
relays each group over a fresh local connection. A stale target
must cause stream rejection without changing either intake set.
The runner also calls the receiving handler directly with altered
fields, duplicate bodies, wrong stream kinds and truncated packets.
Repeat after the competing branch and durable reopen, comparing
the exact individual packets.

## CE 134 replies and CE 135 guarantees

Use the [pinned sharing and distribution rules](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L406-L486).
For CE 134, keep each locally prepared candidate immutable until
the response has been processed. The responder passes its own
checked attestation and registered Ed25519 key to `@ce134.reply`.
The requester supplies the authenticated responder key and its
own candidate to `@ce134.read`. These operations verify the
signing rotation, filtered assignment, original validator position
and signature over the local report digest. The response is exactly
the 32-byte report hash and 64-byte signature. Both the candidate
and body must outlive the returned attestation.

The GP signature covers `jam_guarantee` and the report digest.
The remote packet carries no independent assertion of parent,
slot or position. The local head and candidate provide that
context. Collect two or three distinct verified attestations with
`@guarantee.collect`.

For CE 135, pass one encoded GP guarantee to `@ce135.check` at
publication and on receipt. Use the publisher key in both directions.
A third eligible guarantor may distribute a pair signed by the
other two. Supply digest slots for the work items and disjoint
report encoding scratch. Retain the input and digest slots with the
returned guarantee. The caller schedules publication, chooses
recipients across rotations, waits for additional signatures and
rechecks the complete extrinsic during import.

## Work-package submissions and sharing

Follow the [pinned message order](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L351-L457).
Keep empty bodies as separate messages. The `request` functions
encode only the first body into disjoint caller storage. The
transport supplies each length and both stream endings.

| Kind | First body | Following bodies in order |
| --- | --- | --- |
| CE 133 | LE16 core, package | Concatenated extrinsics |
| CE 146 | LE16 core, mappings | Package, extrinsics, imported segments, import proofs |
| CE 134 | LE16 core, LE16 shard count, mappings | Exact prepared bundle |

A mapping dictionary begins with the number of ordered 64-byte
pairs. Each pair binds a work-package hash to a segments root.
Resolve the required dictionary from local history, including
the empty case. The configured guarantor restricts sharing to
the active shard count for its target inclusion slot.

Run `@ce133.start` on the first body or `@ce146.start` on the first
two before reading large data. Both cap the package at 200 KiB,
check assignment and historical context and execute authorization.
Use the corresponding `finish` with that exact checked input.
CE 133 leaves import acquisition to the guarantor. CE 146 verifies
the supplied segments and proofs against the resolved roots.

For CE 134 send the candidate bundle unchanged after preparing the
local report. Run `@ce134.start` with the authenticated sender key,
then use the returned mappings in `@ce134.finish`. Keep all bodies
and decoding storage alive until local `@guarantee.prepare` with
separate scratch completes. Compare the prepared bundle against
the received bytes before signing. Neither initial authorization
nor decoding alone grants permission to sign.

## CE 142 and CE 143 preimages

Follow the [announcement and request protocol](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L700-L750).
`@ce142.write` announces the LE32 service, BLAKE2b-256 digest and
LE32 byte length in a single message. `@ce142.read` checks service
presence, blob absence and an outstanding request for the exact
length in the supplied state. Keep the announcement alive while
using the offer. The local cap is 32 MiB per preimage.

Suppress duplicate fetches in the caller. Send only the 32-byte
offer hash on the same connection. Serve one unprefixed data body
after `@ce143.matches`. Use `@ce143.read` with the current state
to check length, digest and continued eligibility. The returned
preimage borrows the response. Publication and block admission
remain separate caller actions.
