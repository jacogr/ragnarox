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

## Interpreting the report

Each round queries the six online owners concurrently in fresh native stdio
sessions. A five-second timeout bounds each session. The watcher waits one
second after the round. The JSONL records monotonic round bounds and wall
time at completion. A failed or stale read keeps its partial evidence and
cannot advance the checkpoint. A changed finalized header triggers an
exact-hash walk at the heads revision, in pages of at most 16 through the
prior checkpoint. The first walk reaches genesis.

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

CPU seconds are the last cumulative `ps` sample per owner PID. RSS is the
maximum sampled resident KiB. Short processes and peaks between rounds can
be missed. Disk bytes measure each stopped SQLite file. The watcher never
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
