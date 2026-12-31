<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Six local Tiny validators

Use a fresh, short output path for each run. Each process owns its SQLite
archive, standard QUICHE socket, local evidence socket and private MCP
socket. All network endpoints use IPv6 loopback. The public fixture
contains deterministic signing material. Never use these identities
outside local tests.

## Reproduce the outage

Run from the checkout root after building the [public fixture](README.md).
The external observer needs the pinned MCP SDK in `build/mcp-env`.
For a prepared checkout one command runs the complete test.

```sh
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/panel
```

The Python driver copies only the executable and public inputs into a
fresh directory and runs each owner with an empty PATH. It writes one
RXL1 layout with a future Unix timestamp in seconds encoded as LE64.
Each owner computes its own six-second slots relative to that timestamp.
The controller schedules starts and stops from wall time. It never gives
an owner a block, parent, vote, selected tip or protocol decision.

| Seconds from epoch | Event |
| --- | --- |
| 10 | Six independent MCP clients check a common finalized header. |
| 16 | Validator 5 stops. Save its closed archive under `stopped/`. |
| 27 | The five survivors must demonstrate later common finality. |
| 34 | Validator 5 reopens its own directory and catches up from peers. |
| 38 | One client stops reading. Check advancing finality and reconnect after eviction. |
| 84 | Verify all six finalized slot 11, exact ancestry and bounded state changes. |
| 105 | Stop all six and verify immutable history and signing records. |

The SDK transcripts are in `observations/`. The stopped verifier checks
the entire signed path and durable vote coverage, writes `report.json`
and preserves the archives for independent inspection. Compare common
headers and posterior roots. Revisions and the number of duplicate
signatures in durable evidence can differ between owners.

## Additional schedules

```sh
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/fork --scenario fork
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/control --scenario continuous
```

The fork starts only validator 1 until 8.8 seconds. The five others
start after it has shut down. Their slot 2 proposal extends genesis.
Validator 1 rejoins at 21 seconds. All six must finalize the same
branch through slot 11 at 90 seconds, allowing 24 seconds after the
last supported proposal for the votes to arrive. Only validator 1 retains the
losing slot 1 proposal. Its isolated prevote is the only permitted
gap in peer evidence. The continuous schedule keeps all six available.

To reproduce an interruption during synchronization, request one block per
page and space out imports from the staged suffix in an explicit test build. The event loop
keeps servicing sockets and shutdown while it waits. The normal build
has no such delay.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_sync_pause --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
python3 -B verification/node/panel.py build/ragnarox build/public-tiny build/paused --scenario partial
```

Validator 5 stops 850 ms after its first restart acknowledges readiness.
Check that best advanced from slot 2 to slot 3, finality stayed at slot 2
and the signing record is unchanged. At 46 seconds reopen that same
directory. All six must again converge at slot 11.

These are wall-clock tests. A machine unable to meet the schedule may
miss a slot or the intended interruption and fail the run. Preserve the
transcripts for diagnosis. The initial Tiny fallback epoch, bounded
in-memory history and separate local finality wire are test limits.

## Observed reference runs

Local ARM64, O3, public Tiny profile. The ordinary and interrupted
schedules both finalized
`93f2c7befcf94b411eb4645637c05f26bd426e10f6ae597cd5defcd9d608baaf`
with posterior root
`390ec9a3564ca1541a5898409ca5417ebed9962a7b3a68e7c96b6d5487f7f924`.
The ordinary observer confirmed common slots 1, 4 and 11. The healthy
client completed 28 reads while its peer stalled for 30.3 seconds.
The interruption retained the exact four local vote records, five
decisions and 24 ballots at the intermediate stop. The recovered owner
ended with 124 ballots and the six archives covered all 620 remote votes.

The O0 scheduled fork finalized
`9d756693fd1e195445af94cde38db1cd63eb9fbae094ee8b1339b5898ea21fb2`
with posterior root
`6d82369cc4ded1f160efc2f2edc1750c32a3fca25bc450036ff62ae57d21e733`.
The losing proposal was a separate signed child of genesis.
