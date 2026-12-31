<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# External GRANDPA signing

Use one serialized local writer per database, including every operation
that changes the heads revision. Maintain one zero-initialized
`%SigningSession` per local callback stream. Bind it to a single active
external signer. The session token distinguishes callbacks within this
process. Discard old callback channels on restart.

## Before requesting a signature

Recover the chain from verified transitions and check the [journal](../storage/PROGRESS.md).
Supply the [authority history](AUTHORITY.md), exact eligible heads, all
current audit views, verified monotonic elapsed time and a positive
communication bound. The prevote index is a hint for reading back a
completed local step. Precommit requires both the verified local
completion and a matching retained singleton. A missing or wrong index cannot enable precommit.
Retain the original signed target for restart, or locate it by checking
the accepted targets with `@signing.completed`.

1. Use `@voting.snapshot` for the intended voter and phase. It loads
   the active selector and recomputes both the current and previous
   [rounds](ROUNDS.md) from stored statements at the exact heads
   revision. It also [replays the journal](APPLY.md) with all retained
   evidence. A snapshot with `replayed` false is diagnostic only. Both
   reservation and release refuse it. Always refresh after draining,
   including when the queued evidence concerns a historical round.
2. Call `@signing.reserve` with that snapshot, the same voter and phase,
   a monotonic timestamp and a positive timeout. Only a fresh committed
   reservation returns a public key and exact RXGV1 message. Send that
   pair to the external provider once. The result borrows caller buffers.
   Keep the workspace immutable until the provider has consumed or copied
   the bytes, including during failed reservation attempts. After a timeout
   retire the old callback channel before reusing the workspace.
3. Keep the snapshot and chain immutable until completing or abandoning
   this attempt. No database transaction spans the external call.

## Concurrent intake and publication

Serialize callback, timeout and intake handling. While the gate is open,
defer all revision-changing writes. Use `@voting.queue` for individually
authenticated in-scope prevotes and precommits. It copies into bounded
storage. On capacity exhaustion stop reading from the source until space
is available. Reject malformed statements. Keep unknown headers outside
the durable round pending block retrieval. Defer other inputs at the
source with bounded backpressure. Never acknowledge volatile intake as
durably stored.

Call `@signing.record` with the original snapshot, exact token, current
monotonic time and the returned signature. Use an empty response to
abandon the attempt. The deadline is exclusive. A matching timeout
closes the window, leaves the reservation pending and permits draining.
A late callback cannot complete a closed request. Invalid responses,
changed revisions and uncertain outcomes grant no new signing right.
A successful call records the verified signature only.

Drain every queued ballot via `@voting.drain`, refreshing heads for
each call. A failed admission leaves the item in place. Process any
deferred selection changes and refresh the full chain and audit view.
Rebuild `@voting.snapshot` for the original voter and phase. Only then
call `@signing.release`. A changed decision, stale selector or unsafe
combined evidence suppresses the response. A release consumes the
publication opportunity. Its signature borrows the reservation row.
Copy or encode it before reusing storage. Retain the released vote using
`@admission.vote` like any other signed statement.

On process loss discard all callback state. A historical completion
establishes a local step only after verifying its exact target and
signature. It never gives permission to request or publish another
signature. A pending attempt can leave ordinary progression blocked.
Use a verified catch-up in that case.

## Buffers and checks

* Keep the heads, journal, ballots, authority, message and signing row
  storage disjoint. The reservation row requires 246 bytes. Supply two
  voter descriptors per position per phase for retained messages and
  one hash per retained statement.
* Provide scratch for the larger of RXGA1 and the largest primary
  message. Provide separate RXGV1 message space of header length + 88.
  The selection workspace is disposable after each decision.
* Bound both item count and total queued bytes. Initialize gate counters
  to zero. Never reinitialize a live session to clear a pending request.

Run `tools/native-xllc test tests/finality/gate.xlls -O0` and repeat
at `-O3`. Run `make storage-sqlite` and
`XLLC="$PWD/build/xllc" python3 -B verification/finality/live.py` for the
signed Tiny fixture. It uses public test identities, structural forks
after admission and fresh SQLite databases.
