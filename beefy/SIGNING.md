<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Durable external BEEFY signing

Use one serialized local writer and a zeroed `%BeefySigner` for one
callback stream. Configure the external provider with its public key
and authorized position. Pass that key as `signer`, alongside current
heads, the verified authority history and the last processed finalized
target. Follow the [import rules](IMPORTS.md) to start and resume.
An authenticated local cursor determines which block is next.

## Request and response

1. Call `@beefy.reserve` with monotonic time and a positive timeout.
   Only a newly committed reservation returns a token, 144-byte key
   and 41-byte message. Deliver those bytes once. The request borrows
   the signer session. Keep it immutable until the provider consumes
   or copies it. No transaction stays open across external I/O.
2. Defer revision-changing writes during the bounded callback. Use
   `@gate.enqueue` for buffered deliveries and apply backpressure on
   either item or byte capacity. A zeroed gate alone has zero capacity.
   Assign caller-owned `gate.items` and `gate.data` before enqueueing
   and keep both buffers live through drain. Do not start a parallel
   signer.
3. Call `@beefy.record` on the same stream with the token and current
   monotonic time. A wrong token leaves the actual window open. The
   matching callback closes it even on failure. Use an empty response
   on timeout and retire the old channel before reuse. Reconstruct the
   exact finalized association at the original revision, verify the
   signature and commit the completion before considering publication.
4. Drain deferred input through normal validation. Use `@gate.front`
   and `@gate.consume`. Keep a failed write queued for retry. Refresh
   heads before each decision. Never publish directly from a callback.
5. Call `@beefy.read` with fresh heads after draining. It replays
   finality including late conflicting votes and verifies the stored
   signature under that block's posterior roster. It can recover the
   same completion at a later revision. Consume or copy the output
   before reusing the chain, snapshot, validator or row buffers.

For local publication, call `@beefy.release` in `rx-beefy:release`
after draining, with fresh heads and a disjoint 290-byte destination.
It performs the same readback, derives the roster commitment from that
replay and rechecks the heads revision after verifying the staged
[individual packet](EVIDENCE.md). Only success writes the destination.
The readback result now also borrows its validator descriptors and
their backing snapshot bytes. Keep them immutable through use.
Repeated release returns the same evidence without another provider
call. A new block with the same message still needs its own reservation.

## Recovery and local binding

Close obsolete callback channels on restart, restore the verified
chain and process outstanding inputs before readback. An interrupted,
timed out or refused callback can leave the position pending forever.
Never automatically retry the external signature. After an uncertain
transaction read back the exact association. A pending attempt has no
publishable signature. Preserve the database against rollback.

The RXR1 reservation key is ASCII RXBS1, the 32-byte genesis header
hash, the 32-byte signed block hash and a little-endian u16 position.
The immutable binding contains the 32-byte posterior root, 144-byte
public key and 41-byte message. Use a separate 436-byte row buffer
for the completed record including its 112-byte signature and checksum.

These are local associations. The signature covers only the BEEFY
message. A repeated superpeak with the same key can produce identical
evidence for distinct blocks. Keep their respective reservations and
targets separate. Individual readback conveys no proof of possession
or aggregate eligibility.

## Reproduce the public fixture

From the repository root, initialize the pinned verifier and build
the [test process](../lib/crypto/bls/README.md#public-test-process).

```sh
git submodule update --init --checkout vendor/w3f-bls
make storage-sqlite
CARGO_TARGET_DIR="$PWD/build/bls" cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --lib --example public
XLLC="$PWD/build/xllc" python3 -B verification/beefy/signing.py
```

This optional fixture uses only publicly reproducible test identities
and a structural Tiny fork. It runs both optimization levels with
independent SQLite stores and no network traffic.
