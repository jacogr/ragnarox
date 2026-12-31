<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Native local transport checks

The opt-in relay check runs outside the routine test tree. It copies a
native test binary into an owner-only directory and clears PATH for
every invocation. Python provides the independent socket peer during
verification. The command itself calls the same xllc `@mcp.stdio` used
for the built-in stdio entry point.

```sh
for level in 0 3; do
  tools/native-xllc build verification/mcp/relay.xlls -O"$level" -o build/relay
  python3 -B verification/mcp/relay.py build/relay
done
```

The check requires prompt failure without a connection when stdin, stdout
or both are closed. It also covers pathname limits, ownership and mode checks,
refusal to replace links, regular files or live listeners, cleanup of a
stale private socket and byte-for-byte relay across fragmented transfers.
The local listener requires the node's exclusive data directory lock
throughout its lifetime. Only the server may remove a stale socket.

The client command takes an absolute directory without a trailing slash
or NUL. The pathname including `/mcp.sock` and the terminating NUL must fit
the target's `sun_path`. The client and server use identical newline-delimited
JSON-RPC messages. Each direction of the relay retains at most 4096 bytes.

## Signed Tiny observations

Use the [pinned SDK environment](../../mcp/README.md#standalone-transport-fixture)
with Python assertions enabled. These commands observe an existing public
Tiny test network. They never start validators or schedule consensus. Set
`NODE` to the integrated executable and `D0` through `D5` to the six
absolute private directories. Each process must enable `--mcp`. Use a
fresh report directory per trial.

Run each checkpoint command at the indicated phase. Wait for the command
to finish before changing the set of running nodes.

```sh
PY=build/mcp-env/bin/python
CHECK=verification/mcp/checkpoint.py
OUT=$(mktemp -d build/observation.XXXXXX)

# Before the controller stops node 5.
"$PY" -B "$CHECK" "$NODE" "$D0" "$D1" "$D2" "$D3" "$D4" "$D5" > "$OUT/before.json"

# While node 5 is offline, after all five survivors advance finality.
"$PY" -B "$CHECK" "$NODE" "$D0" "$D1" "$D2" "$D3" "$D4" \
  --before "$OUT/before.json" > "$OUT/offline.json"

# After node 5 restarts in the same directory and all six advance again.
"$PY" -B "$CHECK" "$NODE" "$D0" "$D1" "$D2" "$D3" "$D4" "$D5" \
  --before "$OUT/before.json" --offline "$OUT/offline.json" > "$OUT/recovered.json"
```

The lowest finalized slot in each sample gives a common checkpoint only
if every node proves descent from its exact header. Best branches may
differ. The later checkpoint must include all earlier finalized headers.
Each node reproduces the same ancestry and first bounded change page,
with both point reads for the first changed key when present. The two
shorter paths must concatenate to the full path. The observation fails on
unchanged finality, a missing target, a conflicting header or a path over
256 blocks. The controller records process exits and restart separately.

In a **separate no-outage trial**, allow at least 60 seconds of continued
operation and use one owner-only local Unix socket.

```sh
"$PY" -B verification/mcp/pressure.py "$NODE" "$D0" > "$OUT/pressure.json"
```

One initialized peer leaves discovery replies unread. The driver caps
the burst at 8192 requests and records client write blocking and unread
bytes. It requires the peer to close after 29–45 seconds, with unchanged
byte counts for at least 20 seconds. During that interval an independent
SDK session must observe finalized progress. A new SDK session verifies
the observed headers and a bounded state comparison after eviction.
Every finalized header through reconnect must belong to that path and
finalized slots must never decrease, including outside the pressure
interval. Run `"$PY" -B verification/mcp/test_pressure.py` to replay the
ordering checks without starting a node.
These are client observations of the 30-second service timeout. They
cannot identify individual server syscalls. The driver uses Unix
`FIONREAD` and assumes an advancing local Tiny network.
