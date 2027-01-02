<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local transport ABI

The [xllc declarations](../transport.xlls) define the native layout for
the supported 64-bit hosts. All integers below are unsigned, in host
order. This local interface adds no bytes to the network. The client
chooses the negotiated protocols and interprets all stream bytes.

## Ownership

* `rx_net_bind(config*) -> owner*` copies the configuration. Zero is
  failure. Start from a zeroed xllc endpoint and keep the only copy of
  the resulting opaque pointer. Use one owner per endpoint and one
  thread per owner. Multiple endpoints can share a thread.
* `rx_net_call(owner*, command*, reply*) -> u8` completes a synchronous
  poll or control operation. One indicates a valid event including
  Pending. Zero indicates an error. On error discard the result and
  any output bytes. A caught internal exception permits only shutdown.
* `rx_net_shutdown(owner**)` clears the original slot, invalidates the
  endpoint and releases its resources. Never call with a retained copy.
  Never reuse any of its handles with a new endpoint.

Use properly aligned, initialized, disjoint records and buffers. All
slices are a pointer followed by a u64 element count. Keep inputs
immutable and output exclusively writable during the call. A call
retains no pointers to foreign memory. No callback or provider task
crosses the interface.

## Configuration

Supply a u64 IPv6 loopback port (zero for automatic assignment), a
local identity, PKCS#8 bytes, 1–3,072 peer identities and one or two
distinct ALPN byte strings of 1–255 bytes each. An identity holds
the raw 32-byte Ed25519 key followed by a certificate slice. Use the
public self-signed DER fixtures only. Certificates and private key
inputs are each bounded to 4,096 bytes. The local adapter uses each
validated peer leaf as an exact pin. See [TLS](README.md).

## Commands and replies

Each command contains u64 operation, handle and argument, then input
and output byte slices. Zero unused fields. For stream operations the
handle names a local stream, independent of its QUIC ID.

| Op | Action | Handle | Argument or buffer | Result |
| --- | --- | --- | --- | --- |
| 0 | Port | — | — | Ready with assigned port |
| 1 | Pump | — | 0–1,000 ms total | Ready |
| 2 | Accept | — | — | Ready with pending link handle |
| 3 | Dial | Remote loopback port | Protocol index and 32-byte key input | Ready with pending link handle |
| 4 | Link | Link | — | Pending, Connected or Closed |
| 5 | Open | Link | — | Ready with pending stream handle |
| 6 | Incoming | Link | — | Ready with pending stream handle |
| 7 | Stream | Stream | — | Pending, Stream or Closed |
| 8 | Send | Stream | Nonempty input | Pending, Data, Stopped or Closed |
| 9 | Receive | Stream | Nonempty output | Pending, Data, Fin, Reset or Closed |
| 10 | Sent | Stream | — | Pending, Acknowledged, Stopped or Closed |
| 11 | Finish | Stream | — | Ready |
| 12 | Reset | Stream | Application code below 2^62 | Ready |
| 13 | Stop | Stream | Application code below 2^62 | Ready |
| 14 | Close | Any handle | — | Ready |
| 15 | RequiredDial | Remote loopback port | Index zero and 32-byte key input | Ready with pending link handle |

The native provider supports RequiredDial for a required validator pair
on the standard `jamnp-s/1/` profile with eight lowercase hex digits.
Only the signed driver's standard manager requests it. It enables QUICHE
client keepalive after authentication until close or retirement. A pin
or a protocol match alone cannot opt in. Ordinary Dial remains the default
and works without this extension. Both operations use the same handshake,
polling, flow control and cancellation rules.

Replies contain u64 status, value, initiator flag and a 32-byte peer key.
Statuses in order from zero are Error, Pending, Ready, Connected, Stream,
Data, Fin, Reset, Stopped, Closed and Acknowledged. Connected supplies
the authenticated key, local initiator flag and the negotiated index
into the endpoint's immutable protocol list. Stream supplies the full
transport stream ID. Reset and Stopped preserve the peer code. Data
returns the exact positive byte count up to 16,384. Advance only by that
count. Pending transfers zero bytes. See [polling and cancellation](README.md#pull-driver).

Start an operation once. Poll its handle repeatedly, pumping each
endpoint to progress I/O. Do not retry the start command on Pending.
Close failed or finished handles, including pending requests abandoned
by the application. A failed link or stream establishment retires
the pending handle automatically.

## Shared fixture

From the repository root, initialize the [optional adapter](README.md).

```sh
make verify-network-transport
```

The [fixture generator](../../verification/network/identities.py) accepts
public positions from 0 through 1022. It emits three LE16-prefixed byte strings per position, in order of raw public
key, test PKCS#8 key and test leaf DER. The bridge checks both
optimization levels and can link a replacement shared library using
the same input files. No real credentials or external peers are used.

## Cross-backend checks

Build the pinned transport as above.
Use a trusted local adapter build for each argument. The checks
run on IPv6 loopback only. No endpoint reads production credentials.
For the second command set `RX_OTHER` to the candidate library path.

```sh
export RX_ADAPTER="$PWD/build/network/librx_transport.so"
export RX_IDENTITIES="$PWD/verification/network/identities.py"
python3 -B verification/network/cross.py "$RX_ADAPTER" "$RX_IDENTITIES"
python3 -B verification/network/cross.py "$RX_ADAPTER" "$RX_IDENTITIES" --candidate "$RX_OTHER"
```

The first command checks the baseline at both optimization levels.
The second links a separate native bridge to each library. It runs
baseline pairs, candidate pairs and mixed pairs with both endpoints
taking turns to initiate connections. Use separate library builds
with distinct loader identities. Two paths naming one file are
rejected. All pairs use the same public identity records.

Check both certificate directions, negotiated protocol indices,
mismatched pins, disjoint protocols, reconnection, backpressure
on an unread stream, delivery on another stream, FIN, reset codes,
cancellation, preserved reverse writes and shutdown. Message
framing and application validation have separate loopback tests.

For an isolated capability probe, add `--unsupported sent` or
`--unsupported stop` for the candidate only. These flags require
an explicit error from the corresponding operation. A false ACK
fails even when send completion is unavailable. Refused cancellation
must leave the byte readable. Both successful and refused stops
must preserve writes on the other half. When the baseline cancels
and the candidate lacks send-completion polling, the sender still
has to return the peer code on Send. A partial result establishes
only the listed checks and cannot qualify an adapter for replacement.

## Bounded sampler waits

The [optional sampler](SAMPLING.md) also uses `rx_arm()` and `rx_idle()`.
Both take no arguments and return void. Arm before a sweep on the owning
thread. If the sweep made no application progress, idle checks for
intervening events and can wait up to one millisecond plus scheduling
delay across that thread's endpoints. The adapter owns the sockets
throughout. The xllc client only needs bind, call and shutdown.
