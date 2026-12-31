<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Distributing signed BEEFY commitments

Use [durable release](SIGNING.md) for your own signed responses.
Use `rx-beefy:evidence` to relay and receive individual or aggregated
evidence independently of transport. Obtain a fresh [finalized import](IMPORTS.md)
and use the corresponding trusted chain configuration, genesis header
hash and, for aggregates, [local enrollment](ENROLLMENT.md). Remote
metadata never selects an authorized roster. Publication and receipt
both verify the complete signature against the supplied import.

## Local wire format

These are local interoperability choices. Each packet consists of
the following fields in order. Integers are unsigned little-endian.

| Field | Bytes | Meaning |
| --- | ---: | --- |
| Magic | 5 | ASCII RXBI1 for an individual or RXBG1 for an aggregate |
| Genesis | 32 | Accepted genesis header hash |
| Block | 32 | Hash of the complete sealed header |
| Posterior | 32 | Committed state root after the imported block |
| Roster | 32 | RXBR1 digest of the complete ordered BLS roster |
| Message | 41 | Exact [signed commitment](README.md) |
| Count | 2 | One individual or the nonzero number of aggregate participants |
| Positions | 2 each | Strictly increasing zero-based validator positions |
| Evidence | 112 or 48 | Individual double signature or detached aggregate |

An individual packet occupies 290 bytes. An aggregate occupies 224
bytes plus twice the count. Reject incomplete packets, suffixes and
unknown formats. For aggregate verification supply [group scratch](AGGREGATES.md).
Individual verification requires neither enrollment nor group scratch.

## Ownership and meaning

Supply immutable input views and separate writable buffers. On success
`@beefy.publish` returns the complete packet in caller-owned destination
storage. `@beefy.receive` borrows the evidence bytes from the packet and
the verified positions from caller-supplied slots. Allow a slot per
participant. Discard scratch and its prior views before reuse.

**Only the 41-byte message is signed.** The other fields allow exact
comparison with a local import. They provide no independent proof of
finality, position, voter intent for that block or set identity. A
sender can reframe a valid signature for another block with the same
message and matching keys. The receiver must verify every association
against its own finalized history. A repeated public key can validate
individual evidence at multiple positions. Count each verified key
at most once. Repeated keys are ineligible for aggregation.

Receipt is stateless. Redelivery of identical evidence yields identical
coverage. Keep coverage as a set per verified import, never a sum over
packets. No quorum policy or persistence of remote packets is implied.

## Verification

Build the [release library and public example](../lib/crypto/bls/README.md)
and run `python3 -B verification/beefy/packet.py`. The two-signer
aggregate fixture uses blst 0.3.17 on the first 48 bytes of each
public double signature for test identities 0 and 1022, with a
superpeak of 32 octets of value 9. Python independently frames the
bytes and compares exact republication at both optimization levels.
