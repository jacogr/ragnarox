<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Reports verification

Use [jam-conformance/jam-test-vectors at 3044cc3](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
(CC0-1.0). Run the offline verifier on merged master after setup.

## Isolated cases

```sh
python3 -B verification/stf/reportcases.py /path/to/jam-test-vectors --level 0
python3 -B verification/stf/reportcases.py /path/to/jam-test-vectors --level 3
```

[The runner](reportcases.py) authenticates the complete tiny and full
binary and JSON manifests separately. It checks all fixture bytes against
independent JSON framing before passing five original input spans to
[the native adapter](reportcases.xlls). No target reaches the transition.
A successful result compares the complete sorted package and reporter
sequences, all assignment bytes including both slots, and the isolated
core and service counters. Prior counters must be empty or zero.
The adapter calls the production History pair sorter and Statistics
projections with only incoming guarantees. Pools and all other context
must be unchanged.

Negative cases distinguish malformed guarantee wire data from rejected
admission. Both paths must leave the complete assignment and reporter
arrays and serialized output unchanged. Malformed context or insufficient
staging capacity fails verification. The paired fixture error code is
checked for exact framing. The protocol specifies acceptance or rejection,
so the verifier does not infer a particular error precedence.

These cases supply post-assurance vacancies, posterior active and archived
keys, entropy and offenders. The lookup triples come from supplied history.
The isolated cases have no ancestor headers to establish the actual parent
hash or child prior root. The supplied `known_packages` union substitutes
for missing prior assignment, ready and accumulated chapters for the
freshness check only. These are conditional checks. No independent Safrole
or assurance transition is claimed here.

The report limits flagged as GP change 563 by the fixture README appear
in the pinned v0.8.1 [report constraints](../../vendor/graypaper/text/reporting_assurance.tex).
The checked report encoder enforces them for credential admission using
the [profile gas ceilings](../../types/README.md#chain-parameters-and-state-dependent-bounds).

| Profile | Accepted | Rejected | Wire rejections included | Reports | Verified credentials | Distinct keys summed per batch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tiny | 17 | 43 | 10 | 25 | 74 | 71 |
| Full | 19 | 45 | 11 | 27 | 80 | 77 |
