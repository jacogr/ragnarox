<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Public validator fixtures

Run `python3 -B verification/validator/test_edkeys.py` with Node.js on
`PATH`. No package install or network access is needed.

`edkeys.ed25519(count, message)` signs the exact bytes with Node's Ed25519
implementation. It returns two byte strings in validator order, one with
32-byte public keys and one with 64-byte signatures. Each covers indices
zero through `count - 1`. The caller supplies the signing domain.

These deterministic test seeds are public. Keep them out of node key
storage. The first six indices repeat the one-based index byte 32 times.
The remaining indices repeat its four-byte little-endian encoding eight
times. Tiny and Full therefore share the same first six validator keys.

## Signed validator integration

After `make setup` and [Bandersnatch setup](../../lib/crypto/bandersnatch/README.md)
run from the repository root with Node.js, Python 3, Rust and Clang on PATH.

```sh
XLLC="$PWD/build/xllc" python3 -B verification/validator/integration.py
```

This separate linked test builds both optimization levels. It uses Tiny
and Full with 6 and 1023 active validators. The first call prepares a
431-byte report from a 265-byte work package. The synthetic historical
view contains a single service with code available at slot one. Its guest
returns its argument bytes for authorization and refinement. The fixture
supplies a matching retained lookup anchor, an authorized pool on core
one, empty assignments and queues, zero rotation entropy and slot five as
the selected head. These are explicit trusted inputs. The fixture does
not derive the entire prior chain from genesis.

Python signs the exact report digest externally. The second call repeats
preparation, verifies the returned local signature and a peer signature,
orders both credentials and passes the resulting guarantee to Reports.
The slot-six envelope has 5 or 683 real assurance signatures. The test
checks the extrinsic commitment, resolves Assurances and verifies the
fallback seal and entropy proof before deriving audit duties.

At JAM second 36 the initial auditor announces core one and withholds its
vote. A replacement draw using this no-show is too early at 43 and valid
at 44. The auditor copies only the canonical report, parity columns and
proofs. The test clears the producer workspace and verifies that a missing
column leaves the evaluation pending. Restoring it completes independent
replay. A separately sealed sibling uses different assurers. Its audit
view rejects the first block's announcements, local readiness and decision.

In a separate scenario the external fixture signs a changed refinement
output with the same package and erasure commitments. The signed report
passes admission and yields a negative judgment only after recovery.
The initial auditor signs that decision. The remaining votes arrive in
reverse order, including a duplicate delivery. At 5 or 683 distinct
negative votes the harness builds a bad verdict and two culprits, passes
the proposal to the Disputes transition at slot seven and checks the
recorded target and offender set. Reusing the evidence then yields no
second verdict.

All private signing material stays in public test providers. No keys are
loaded from a node. Persistent state, peer transport, wall-clock scheduling
and production key management are outside this harness.

## Caller-owned judgment reservations

Run `python3 -B verification/validator/test_guard.py` for concurrent
requests, response uncertainty and same-sign retries. The optional
`first` argument to `ed25519` selects a contiguous range of public test
identities. The local callback asks for exactly one signature. The peer
quorum excludes the local index and reuses the admitted vote on duplicate
delivery.

The caller shares one `JudgmentGuard` across views. It reserves the public
Ed25519 key and report digest under a lock before contacting the provider.
Neither slot, fork, tranche, validator index nor epoch enters this identity.
A second caller cannot issue an opposite judgment, even while the first
request is in flight. A completed same-sign retry returns the cached bytes.
An uncertain outcome stays reserved. The linked test submits a deliberately
opposite request on the sibling for each sign. The signature must still
pass the native verifier before it can enter the view.

The fixture keeps reservations in memory for one process only. Live callers
must persist the reservation before signing and recover it across restarts.

## Local assurance

In the positive scenario validator zero obtains its real audit chunk
and path from the prepared guarantor. Core one assigns shard 3 on Tiny
and 342 on Full. The first recovery group supplies parity shards in
both profiles. This package has no exports.
After verified custody the local request goes to an external public
test signer. The provider checks the parent, canonical bitmap and
registered key before signing once. The native adapter verifies the
reply and compares it with the independently signed sealed envelope.
The harness places this record last, collects the complete batch in
validator order and submits it to Assurances before opening audit duties.

These offline scenarios use fixed, independent fixtures. The remaining
votes are peer inputs. Nonempty exports and proof pages are tested in
[the custody cases](../../tests/assurance/column.xlls). Production callers
must pin delivered data independently of guarantor storage and reserve
signing before provider invocation as described in
[availability assurance](../../assurance/README.md).
