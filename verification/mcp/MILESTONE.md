<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Independent Tiny milestone observation

Use Python 3.11 or newer with the SDK from `verification/mcp/requirements.txt`.
The stopped audit also needs the normal storage verification build environment
from `make setup`. Run the deterministic transcript tests separately from CI.

```sh
build/mcp-env/bin/python -B verification/mcp/test_milestone.py
```

The controller supplies a native public Tiny panel with the epochgrid genesis,
six private directories numbered 0 through 5 in original identity order,
and MCP enabled. Start the watcher before launch, using a fresh short base
path and an unused log outside that directory. The controller atomically
replaces `processes.json` in the base with an array of six PIDs on launch
and each change, using null for offline owners. It creates `finished` after
the last shutdown. Stop the watcher manually if controller setup fails.
A truncated log cannot pass the audit.

```sh
sdk=build/mcp-env/bin/python
observer=verification/mcp/milestone.py
base="$PWD/build/live"
log="$PWD/build/live.jsonl"
"$sdk" -B "$observer" watch "$base/ragnarox" "$base" "$log" &
watcher=$!
# Run the panel controller here, keeping the linked binary at BASE/ragnarox.
wait "$watcher"
"$sdk" -B "$observer" audit "$base" "$log" --rotating > build/live-report.json
```

Use `--rotating` with the active roster adapter for changing electorates.
Omit it for fixed-roster panels. To require a live count, add
`--minimum 1000` to the audit. This also requires live coverage of the
stopped tip and a confirmed return for each observed PID change.
Without this option the report can describe a shorter panel or a tail
that finalized during shutdown. Review gaps and schedule coverage separately.

For a milestone claim, record the common anchor and tip hashes and compare
the planned outages and restarts with controller timestamps, observed PIDs
and confirmed checkpoints before and after each event. A restart missed
between polls cannot trigger the recovery check. Preserve all six cold
copies for a claim about restart persistence. Check snapshot gaps, skipped
slots and off-chain blocks against the run criteria separately. The minimum
counts parent edges and imposes no limits on these metrics. Use complete
default rounds inside the required windows for simultaneous observations.

## Interpreting the report

Each round queries the six online owners concurrently in fresh native stdio
sessions. A five-second timeout bounds each session. The watcher waits one
second after the round. The JSONL records monotonic round bounds and wall
time at completion. A failed or stale read keeps its partial evidence and
cannot advance the checkpoint. A changed finalized header triggers an
exact-hash walk at the heads revision, in pages of at most 16 through the
prior checkpoint. The first walk reaches genesis. For a positive distance
of D parent edges, the join needs `ceil((D + 1) / 16)` pages because both
endpoints are included. Advances of 15, 16 and 17 blocks take one, two
and two pages respectively. Advances of 999, 1000 and 1001 each take 63.
The last page may continue below the checkpoint. All pages in a default
session share one deadline. Offline replay verifies the count without
establishing live completion within that deadline.

The audit checks each owner's stopped maps, signed history and finality
journal. It compares all six pre-restart copies when the controller supplies
`0.closed` through `5.closed`. It matches each live best and finalized header
to the owner's retained history, checks finality at its reported revision
and replays every page. Revisions are local to each owner. Two successful
heads replies at one local revision must agree across reconnects. At each
retained catalog revision, best hash, finalized hash and eligibility must
also match the stopped RXM1 record. Two copies of that revision must agree.
For earlier revisions without a retained catalog, the journal authenticates
finality and the archive authenticates header contents. The exact historical
best selection and eligibility cannot be independently recovered.

The anchor is the last block common to the six confirmed prefixes in the
first round with coverage of every owner. Allow time to establish it.
Only subsequent parent-linked blocks through the last common live prefix
count. Skipped ranges are inclusive gaps on that chain. A skipped slot may
have a sibling. The off-chain count includes distinct retained blocks outside
the stopped finalized path, including any unfinalized extensions.

Each owner's `cpu` records the last valid cumulative `ps` seconds per PID.
`rssKiB` is the peak valid resident KiB, or zero without usable readings.
`resourceSamples` counts valid, missing, invalid, outside-lifetime and offline
observations. A zero resident set invalidates the pair. Zero CPU with positive
RSS is valid unless the counter regresses. Regression or observed PID reuse
puts the PID in `resources.ambiguousPids` and excludes its readings from
aggregates. The raw transcript stays unchanged.

With controller `lifecycle.jsonl` and per-owner PID files, each phase in
`resources.windows` reports `sampledCpuSeconds` across six processes,
including valid shutdown readings taken before close. A missing process or
ambiguous identity makes the sum null. Short processes and peaks between
rounds can be missed. For simultaneous rounds, `samples` and `excluded`
count eligible and rejected rounds with the exact six PIDs. Eligible rounds
must finish before stop and have six valid readings. `cpuSeconds` is the
difference between the first and last eligible sums, with monotonic round
starts `start` and `end` and duration `seconds`. Fewer than two distinct
endpoints give a null delta. Without controller evidence, windows are empty.

Disk bytes measure each stopped SQLite file. The watcher never
opens a live database. Recovery runs from the first round seeing a new PID
to completion of the first round confirming the highest previously sampled
peer finality or a descendant. A null duration means recovery remained
unconfirmed. These timings include sampling delay. They cannot establish
the exact restart instant, continuous availability or the source of catch-up.

## Evidence during an outage

Record a monotonic timestamp after owner 5 has exited and another immediately
before launching its replacement. Use the same host clock as the watcher.
To claim the five peers were observed finalized at slot 25 during the outage,
require a single audited round with `stopped <= start <= end < returning`,
owner 5 marked offline, and successful samples from all five other owners
with identical finalized headers at slot 25. Ignore rounds crossing either
boundary. If none qualifies, report the in-window observation as missing.
Keep subsequent six-owner agreement and any trace evidence separate.

## Heads coverage and verification lag

Inspect each owner separately. A slow peer can delay a whole sampling
round. The following fields distinguish continued service from the
availability of a fully checked ancestry segment.

| Owner field | Meaning |
| --- | --- |
| `headsReads`, `maxHeadsGapSeconds` | Validated heads replies, even if a later page failed, and the longest gap between their completion times |
| `reads`, `maxReadGapSeconds` | Complete snapshots and the longest gap between their round ends |
| `missingHeads` | Reasons a sample had no heads reply, including planned offline samples |
| `incompleteSnapshots` | Reasons a sample with heads could not complete, including stale pages |
| `lastObserved`, `lastConfirmed` | Last observed finalized hash and last hash with a complete verified prefix |
| `lagBlocks`, `maxLagBlocks` | Final and peak distances in parent edges from the verified prefix to observed finality at round end |
| `maxLagSeconds` | Longest interval from a round ending behind to a round catching up, or through log completion if unresolved |
| `unanchoredReads` | Heads replies before a verified prefix exists, excluded from lag distances |

Both gap metrics include the initial wait and the tail through log completion.
An offline period can extend an existing verification lag. A missing heads
reply alone cannot establish when a new block finalized. The observed lag
duration can therefore understate the actual interval.

New samples with requests include `calls` in issue order. Each records
`tool`, monotonic `start` and `end` in seconds, and whether a validated
tool reply `returned`. Failed and interrupted calls retain their boundaries.
Initialization and session shutdown are outside these intervals. The
`tools` summary reports attempts, returns and maximum elapsed seconds.
Historical transcripts use round end for heads completion and have no
tool timings. Neither heads coverage nor partial pages advance the count.

## Independent polling and bounded backfill

For extended runs, pass `--independent` to `watch`. The usual `audit`
command detects the opening `independent` monotonic timestamp. Each
subsequent JSONL record has an original `owner` index and a single entry
in `samples`. Records arrive in completion order. This mode does not
produce simultaneous six-owner rounds. Keep the default watcher for
outage checks that require a whole round inside a measured interval.

One task per owner opens a fresh session, queries heads, requests at most
one 16-block ancestry page within the same five-second budget, then waits
one second. No task waits for another owner's SDK reply. Each new target
starts with the revision-pinned diagnostic. If it goes stale or times out,
the next session retries the frozen hash without a revision. Longer walks
continue at the last page's exact parent. A newer head cannot move the
target, and a PID change does not erase the pending walk.

The audit checks the selector, the reply's own revision and heads,
every edge and posterior root, and the complete join to the prior tip
or genesis. It preserves any newer observed finality as unverified lag.
A returned partial segment is `pending`. A successful hash-only join
is `backfilled` and advances the verified prefix without counting as
a complete pinned snapshot. Both appear in the snapshot gap breakdown.
The six-owner count still uses the shortest confirmed prefix after the
first shared anchor. The stopped tail cannot satisfy `--minimum`.

Independent mode measures `longestRoundSeconds` over individual polls.
Recovery uses the highest peer checkpoint confirmed before the new PID's
poll began. The last observed hash can come from the metadata of a later
ancestry reply. Tool intervals describe SDK calls, not native processing
time. Run the independent tests with the same SDK environment.

```sh
build/mcp-env/bin/python -B verification/mcp/test_backfill.py
```

## Synchronized first-page evidence (opt-in sync-page-v1)

Use a fresh base on a single host with a shared monotonic clock and local
file locking. This command has its own files and score. Existing milestone
logs, independent walks and the default watcher retain their original rules.

```sh
sdk=build/mcp-env/bin/python
observer=verification/mcp/coherent.py
"$sdk" -B verification/mcp/test_coherent.py
"$sdk" -B "$observer" watch "$base/ragnarox" "$base" "$log"
# Separately, after shutdown and watcher completion
"$sdk" -B "$observer" audit "$base" "$log" --minimum 206
```

The external controller must use one `roster.Publisher(base)` from
`verification/mcp` for the whole run. It owns all process operations.
For each pin 0–5, including each replacement, use the following order.

1. Call `mark("spawn", pin, pid)` after launch. Call
   `mark("ready", pin, pid)` only after a positive readiness check.
2. Call `mark("withdraw", pin, pid)` **before** sending a signal. Record
   the actual signal with `mark("signal", pin, pid, 15)`.
3. Record `mark("reap", pin, pid, returncode)` after waiting and
   `mark("closed", pin, pid, closed_ok)` after checking closure.
   Only status zero and boolean true pass. In exceptional shutdown paths
   still withdraw advertised PIDs, collect outcomes and log failures
   (e.g. `mark("failure", pin, pid, message)`). Never fabricate a missing
   transition. A failed or incomplete lifetime invalidates the run.
4. Call `mark("finish")` once after all teardown. Stop the watcher manually
   on a controller crash. Keep the final roster, ordered event log and
   watcher log together. Do not edit, truncate or reuse them.

Each transition atomically replaces `sync-page-v1.json` with six assignments
or explicit absences and appends its bracket to `sync-page-v1.jsonl` under
the same lock. Replay reconstructs every snapshot, rejects PID reuse and
checks the observation times on both sides of each gather. A transition
during a round excludes the entire round from progress and usage. Returned
metadata still has to agree with the stopped journal, commitments and any
catalog retained for that revision. No fallback to `processes.json` exists.

Each selected owner has one five-second deadline from session entry through
cleanup. The watcher cancels overdue work and excludes late exits, including
cleanup overruns. SDK cancellation can take time to drain. The first
unversioned ancestry page supplies both the observation interval and the
metadata. Heads only selects the hash. Remaining pages use the first page's
revision and descend to genesis or the prior verified checkpoint in this
generation. A repeated tip requires a fresh depth-one page. A changed final,
stale continuation or interrupted session gives no checkpoint. Every attempt
records its selector, times and returned SDK text and parsed structured
content or transport failure. A session is limited to 2 MiB of encoded calls.
A malformed transcript fails replay.

The score spans the first and last rounds in which all six eligible owners
proved the same finalized hash. It counts parent edges, excluding the anchor,
and reports skipped slots separately. Concurrent sampling does not establish
simultaneous publication. Intervening blocks can be proved by ancestry
without being individually sampled. With `--minimum`, require at least that
many edges, a unanimous observation of the stopped tip in the final
generations and a verified join for every lifetime. Use `--rotating` for
rotating stopped verification. The ordinary stopped signing and restart
checks apply.

Per-owner gaps include the initial and trailing unsampled time. CPU deltas
use the first and last available reading per PID, RSS is a sampled peak in
KiB, and missing readings are counted. Ready-to-first-join measures proof
latency, including sampling delay. These are recorded SDK and controller
observations. Only `catalogued` reads have a retained exact catalog for
selection and eligibility. The logs supply no independent native publication
timestamps, process attestation, authenticated wire bytes or guarantee
against deliberate rewriting. The watcher never opens a live database.
