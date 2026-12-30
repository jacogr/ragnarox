<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Reports

[Guarantor assignments](../vendor/graypaper/text/reporting_assurance.tex)
use the [shuffle from the utilities appendix](../vendor/graypaper/text/utilities.tex).
Supply the header slot, the configured rotation period (four slots for tiny,
ten for full), and the active and previous validator sequences and entropy
after Safrole.

Use `@reports.previous` to select the rotation for a guarantee slot. A present
false selects the header rotation. A present true selects its predecessor.
Future slots and slots before both rotations fail.

`@reports.rotation` writes one core index per validator to disjoint caller
storage. It borrows the corresponding unfiltered validator sequence. Within
an epoch both rotations use active validators and entropy entry 2. At the
first rotation of an epoch the predecessor uses previous validators and
entry 3, including the previous population size for the shuffle and rotation
modulus. A predecessor before genesis fails. Invalid dimensions and short
storage leave the destination untouched.

The rotation alone does not admit a guarantee. Credential checks must apply
the posterior offender filter without changing validator positions.

## Credentials

`@reports.credentials` takes the posterior epoch view, packed sorted C(5)
offender keys and the guarantees in extrinsic order. It checks active core
order and shard count, chooses the rotation for each guarantee and uses
[the Safrole filter](SAFROLE.md) before verifying two or three distinct
assigned credentials in ascending validator order. The Ed25519 message is
the 13 ASCII bytes of `jam_guarantee` followed by the Blake2b-256 digest of
the canonical work-report. The checked report encoder enforces structural,
size, export and aggregate gas limits.

Supply disjoint disposable byte scratch for the largest encoded report and
a separate output array for the distinct reporter keys. Three entries per
active core suffice. A short buffer or invalid input returns absence and
leaves the output untouched. Scratch may change. The sorted result borrows
validator key bytes and remains usable while those bytes remain live and
unchanged. Contextual checks and assignment publication are separate.

## Context

`@reports.context` checks a credential-validated batch against borrowed,
decoded state. Supply complete prior C(1), C(10), C(14) and C(15), the
[corrected history](history.xlls) from C(3), and prior service accounts
in strictly increasing service id order. Only accounts referenced by work
digests are required. The prior code must match each digest and the gas
allowance must meet the service minimum.

An incoming package must be distinct across the batch and absent from the
entire prior pipeline, including assignments cleared during this block.
The separate post-assurance assignments determine core vacancies. Reporting
only reads the authorization pools. Prerequisites and segment lookups may
reference any package in the batch or recent history, including forward
and mutual references. Each lookup must match the package segment root.

Use `@reports.ancestor` on retained canonical signed header bytes and the
next child on the selected chain. It checks slot order and the full header
hash against the child parent field, then borrows the child parent and
prior state root. The current header can serve as the child. Keep its bytes
alive together with all other retained child bytes. The caller establishes
chain membership and authenticates headers separately. The lookup horizon
is 24 slots on tiny and 14,400 on full. Missing evidence fails even for
an anchor within the age bound. The ordinary context anchor also requires
the exact slot, header hash, post-state and accumulation superpeak in
corrected history.

## Assignment publication

`@reports.apply` combines the credential and contextual checks. Its inputs
are the posterior epoch view, posterior offender set, prior context,
post-assurance assignments and ordered incoming guarantees. Supply byte
scratch as for credentials, one assignment slot per configured core and
enough reporter slots for the resulting set. Both arrays and scratch must
be disjoint from one another and from all inputs.

Failure returns absence without changing either result array. Scratch can
change. Success preserves untouched assignments, installs each complete
guarantee at its core and records the header slot as its registration
time. The signing slot in the guarantee stays unchanged. Reporter keys and
assignment fields borrow the original validator, guarantee, digest and
prior assignment backing bytes. Retain the backing storage unchanged for
the lifetime of the result.
