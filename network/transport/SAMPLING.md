<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline transport sampling

Build the pinned adapter and the public identity generator as in
[Shared fixture](ABI.md#shared-fixture). Run the conformance checks first.
Use one process per adapter and sample mode on an otherwise idle
machine. The only traffic is IPv6 loopback.

```sh
export RX_ADAPTER="$CARGO_TARGET_DIR/release/librx_transport.so"
export RX_IDENTITIES="$CARGO_TARGET_DIR/release/examples/identities"
python3 -B verification/network/sample.py "$RX_ADAPTER" "$RX_IDENTITIES" \
  --links 5 --rounds 30 >build/quinn.json
python3 -B verification/network/sample.py "$RX_ADAPTER" "$RX_IDENTITIES" \
  --links 5 --rounds 5 --counts >build/quinn-counts.json
```

On macOS use the matching `.dylib`. Supply only trusted local builds.
Use the same identities, links and rounds across providers. The native
bridge checks the loaded provider image against the requested file.
It accepts 1 through 64 peers subject to provider limits. The driver
runs outside Make and CI. It has no production backend selector.

One hub establishes each connection separately. Every measured round
opens one stream per leaf, checks all bytes, sees both FINs and closes
every stream. Peers synchronize at each frame and FIN. An exchange may
span many short sends and reads. The interval includes a Python call
into xllc, all framing, all adapter calls and body comparisons.
Certificate construction, linking, setup and shutdown are outside it.
Each shape gets one warmup round. Handshakes are reported separately
without warmup.

| Shape | Kind | Request bytes | Response bodies in bytes | Framed bytes per exchange |
| --- | --- | ---: | --- | ---: |
| Tiny | 141 | 97 | none | 102 |
| Full | 141 | 139 | none | 144 |
| Shard | 137 | 34 | 16384, 65536, 330 | 82301 |

Each synthetic body repeats octets 0 through 255. The hash includes
the kind and each LE32 length. The counts exclude QUIC overhead.
These measurements omit application validation, proof generation
and transport acknowledgment polling. Check unsupported operations
separately with the cross-backend driver.

The JSON retains every latency in nanoseconds. Median, nearest-rank
p95 and all-thread process CPU per round refer to a complete batch.
MiB/s uses framed bytes over elapsed wall time. RSS delta subtracts
the loaded snapshot from the post-shard snapshot. Thread and memory
snapshots may miss peaks. Repeat fresh processes in mirrored order.
Compare medians of the same per-process statistics and report ranges.

`--counts` builds an isolated copy of the transport module with
counters instead of recording timings. The two arrays use ABI opcode
order, starting at Port. A sweep pumps the hub and each leaf once.
Idle means no observed application progress in a complete pass.
An individual pump can still do internal work. Offered bytes include
repeated suffixes. Initialized bytes count receive scratch clearing.
Sent and received must both match the framed byte total. The counters
cannot observe internal copies or provider worker queues.

Ordinary sampling uses only zero-wait pumps. Experimental providers
may optionally export `void rx_arm(void)` and `void rx_idle(void)`.
With `--bounded`, arm once before each sweep, then wait once only
when the complete sweep was idle. The same driver thread owns all
endpoints. The provider must retain intervening notifications and
bound the wait (the comparison uses 1 ms plus scheduling delay).
Pair this with a zero-wait run of the identical binary. The pinned
adapter needs no extra symbols for the default run.
