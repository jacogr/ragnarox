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
