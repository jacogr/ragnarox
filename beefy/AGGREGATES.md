<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Aggregate signer coverage

Use `rx-beefy:aggregate` with an immutable [finalized posterior](IMPORTS.md)
and an independently configured [enrollment](ENROLLMENT.md). Supply the
same chain configuration and accepted genesis header hash as for the
import. Trust those local inputs only after verification. A remote party
cannot choose the roster, manifest pin or authorized import.

Both operations take a nonempty, strictly increasing list of zero-based
u16 positions. They validate the entire manifest and resolve keys and
possession proofs in the supplied position order. Unlisted positions
have no usable proof. Each signer key must be unique across the full
roster. Use separate scratch for one proof descriptor per roster slot
and the packed rows below. Keep all inputs immutable and disjoint from
scratch and output. Discard scratch contents after every call.

* `@beefy.combine` takes one 112-byte signature per listed position and
  requires 368 scratch bytes per participant. The foreign verifier
  checks each submitted double signature and possession proof, then the
  resulting aggregate. Only success writes the 48-byte output.
* `@beefy.group` takes one 48-byte detached aggregate and requires 256
  scratch bytes per participant. The verifier checks the possession
  proofs and the aggregate over the selected public keys and message.

The internal row format concatenates the double key, proof of possession
and, for construction only, the individual signature. The Rust library
validates each key and proof again before aggregation. It has no trust
in a caller-supplied enrollment flag. Only the native wrapper enforces
the configured pin, roster and position policy.

Success means the supplied key set verifies the signature for this
41-byte message. A consumer chooses its own coverage policy. The
signature alone cannot attest to a local block association, enrollment
manifest or signer list. In particular equal messages and the same keys
can verify across distinct imports.

Build the library and public test process as described in
[the verifier guide](../lib/crypto/bls/README.md). Run
`python3 -B verification/beefy/group.py` for Tiny and Full sparse groups
at both optimization levels. The Rust tests include a separate match
against the two-signer JAM fixture.
