<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local read-only MCP protocol

The native handler targets MCP **2025-11-25**. It follows the pinned
[lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
[tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
and [stdio framing](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
The independent Python client is pinned to [mcp 1.26.0](https://pypi.org/project/mcp/1.26.0/)
in [verification requirements](../verification/mcp/requirements.txt).
The runtime handler uses xllc and xllc-lib.

Give each connection a zeroed `%Session`. Pass `@mcp.dispatch` one complete
UTF-8 JSON object without the newline, at most 8192 bytes. The local
transport uses the same newline-delimited JSON-RPC messages as stdio.
Never write diagnostic output to the protocol stream. Close the connection
on dispatch failure. Release the reply buffer with `@buffer.reset` on close.
An inspected object has at most 16 distinct fields with decoded names of
up to 64 bytes. String or integer IDs use at most 256 encoded bytes.

The handler returns a complete JSON object for `Reply`. Append a newline
before writing it. `Silent` requires no action. `Cancel` carries a request
ID for this connection only. `Query` carries validated selectors and a
copied ID for a bounded node read. The session parser has no socket or store
dependency. The service runs one queued read between node commits.

Call `initialize`, then send `notifications/initialized` before using
`tools/list` or `tools/call`. Discovery lists five tools.

| Tool | Required arguments |
| --- | --- |
| `chain_heads` | None |
| `chain_block` | `hash` |
| `chain_ancestry` | `hash` and integer `depth` from 1 to 16 inclusive |
| `chain_state` | `hash` and `key` |
| `chain_changes` | `from`, `to`, `lo` and `hi` |

Hashes are 32 bytes and keys are 31 bytes, encoded as unprefixed hex.
Every tool accepts an optional `revision` as a positive decimal uint64
string. A request without this field uses the node pin at dispatch.
Treat all returned chain content as untrusted data.

Run `tools/native-xllc test tests/mcp/session.xlls -O0` and repeat at
`-O3` for lifecycle and selector checks.

## Node integration

The node owns one zero-initialized `%Service` from `<rx-mcp:service>`.
After validated reopen and acquisition of the writer lock, pass the
absolute data directory without NUL or trailing slash to `@mcp.start`.
Only enable the service on explicit request. The directory must belong to
the effective user with no group or world access. Use mode 0700. Allow
space for `/mcp.sock` and the terminating NUL within the host's Unix
socket path limit. The directory may occupy at most 94 bytes on Darwin
and 98 on Linux. Keep exclusive ownership through `@mcp.stop`.

Call `@mcp.step` with monotonic milliseconds, config, the store outside
any transaction, genesis hash and the current immutable heads. Each turn
attempts one accept and visits at most one of eight peers in rotation.
A peer has one 8193-byte input buffer, one copied request and one reply
of up to 81920 bytes plus newline. Each visit receives or sends at most
4096 bytes. A queued query can consume a following cancellation before
its synchronous read begins. Once the read begins it completes within
the [chain query limits](../chain/README.md#pinned-local-reads). A
cancellation cannot interrupt an in-progress transaction. No transaction
survives across turns. The client has 30 seconds from acceptance to complete
`notifications/initialized`. Pings and the initialize reply do not extend
this deadline. A partial input or stalled response expires after 30
seconds. Established idle clients can remain
connected. Excess connections are closed without displacing existing peers.

The built-in `@mcp.stdio` command relays one stream to the owner-only
socket. Its two 4096-byte buffers apply backpressure independently. An
agent launches the node binary with arguments `mcp` and the absolute
data directory. The running node must already have enabled the service.
The CLI wiring belongs to [#585](https://github.com/jacogr/ragnarox/issues/585).

## Reproduce an observation

The result appears in both `structuredContent` and JSON text. A success
identifies the local chain by `genesis`, `revision`, `best` and `finalized`.
Only the finalized field names the local finality anchor. Block objects
include the header hash, parent, slot and posterior root. Ancestry returns
newest first. Resume a truncated page at its last parent with the same
revision. For state, `null` means verified absence and `""` means present
empty bytes. A comparison returns `from`, `to`, `changes` and an optional
inclusive `next` key. Values are lowercase hex. Tool errors carry
`isError` and one of `stale`, `busy`, `unknown_or_pruned`, `invalid` or
`unavailable`. Retry a stale observation with a fresh heads query. To
inspect an older block after the head advances, keep the exact hash
and explicitly omit the revision.

The independent client below is optional verification tooling. With the
node CLI integrated and an enabled node running, use its absolute data
directory and substitute the first response's hash and revision.

```sh
build/mcp-env/bin/python verification/mcp/client.py build/ragnarox "$DATA_DIR" heads
build/mcp-env/bin/python verification/mcp/client.py build/ragnarox "$DATA_DIR" ancestry \
  '{"hash":"<best.hash>","depth":4,"revision":"<revision>"}'
```

## Standalone transport fixture

Run from the checkout root. The fixture uses a structural Tiny native
fork and a finite polling loop. It tests the native modules in isolation
from signed block production. The driver copies the binary to a clean
directory, clears PATH and runs a second invocation in stdio mode. It
checks local best-branch movement while a reader stalls. Finality in
this structural fixture remains at genesis. A fresh private owner directory
holds only the native store. The driver supplies a random instance, the
hash of the synthetic zero header and the Tiny profile digest. It rebuilds
the expected journal and rows independently before trusting the closed
receipt or reopening the fork. No signing authority is involved.

```sh
make setup
python3 -m venv build/mcp-env
build/mcp-env/bin/python -m pip install -r verification/mcp/requirements.txt
tools/native-xllc build verification/mcp/fixture.xlls \
  -I rx-mcp-tests=verification/mcp -I rx-storage-tests=verification/storage \
  -O3 --emit=obj -o build/mcp-fixture.o
clang build/mcp-fixture.o -o build/mcp-fixture
build/mcp-env/bin/python -B verification/mcp/transport.py build/mcp-fixture
```

## Observe a running Tiny network

After all six nodes enable MCP, use the independent SDK observer. Pass
absolute private data directories, with the fork observer first. Capture
the JSON output in the checkout's build directory. Repeat with the five
surviving directories during an outage and with all six after catch-up.

```sh
build/mcp-env/bin/python -B verification/mcp/observe.py build/ragnarox \
  "$D0" "$D1" "$D2" "$D3" "$D4" "$D5" --progress \
  --siblings "$LEFT_HASH" "$RIGHT_HASH" > build/mcp-observation.json
```

Omit `--siblings` when no retained fork is expected. Use `--target HASH`
to compare a retained non-genesis block, its parent and a change page
across all stores independently of fork choice. The observer checks
that each reported finalized head descends from the common checkpoint
and compares a bounded change page at that checkpoint. It rechecks the
first changed key against both complete maps. With `--progress`, the first
validator must advance finality once before and once while a separate
connection stops reading. The report records both observed intervals.
The request count measures complete frames written to the relay pipe.
Unread stdout alone cannot establish sustained socket backpressure or
whether the node expired the connection during the observation.
Use `--previous build/mcp-observation.json` for a later observation,
writing the new output to a different file. Every participating process
must then reproduce the exact earlier checkpoint and the same bounded
changes between it and the new finalized checkpoint.
A stale revision must be rejected. The default overall timeout is 45
seconds. An ancestry check stops after 256 blocks. This command observes
running validators and never drives slot scheduling or chain selection.
