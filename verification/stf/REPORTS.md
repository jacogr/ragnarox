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

## Signed tiny replay

```sh
tools/native-xllc test verification/stf/reportspans_test.xlls -O0
tools/native-xllc test verification/stf/reportspans_test.xlls -O3
python3 -B verification/stf/test_reporttrace.py
python3 -B verification/stf/reporttrace.py /path/to/jam-test-vectors --level 0
python3 -B verification/stf/reporttrace.py /path/to/jam-test-vectors --level 3
```

[The linked replay](reporttrace.py) needs the locked Cargo dependencies
in the local cache and the pinned Safrole reference string under
`stf/safrole`. [The linking helper](../crypto/bander.py) verifies the
reference string and initializes the consumer with a tiny ring capacity
of six. The selected optimization level applies to the combined transition
and the separate Statistics regression oracle. The Rust library uses its
locked release build.

Both manifests bind every original JSON and binary pair. Each family
starts from its own supplied genesis header and state. Genesis supplies
a lookup anchor without another transition or seal verification. Every
numbered step checks the parent hash, prior root and continuity from the
previous step. The archive retains up to 24 exact signed headers. The
[native adapter](reportinputs.xlls) walks their hashes and child state
commitments back from the current header. The runner independently checks
every JSON lookup triple against the original chain. The supplied JSON
slot is the historical ceiling and must agree with the signed wire slot.
This does not independently establish a wall-clock observation.

[The transition](reporttrace.xlls) computes post-judgment offenders and
assignments, then Safrole, Assurances, Reports and observable Statistics.
It consumes prior pipeline chapters and accounts, corrects the newest
history record, and serializes only admitted assignments. It checks reporter
membership in both directions against an independent index projection.
A [separate cursor](reportspans.xlls) walks the original block and
compares each complete report byte range with the canonical encoding used
for credential verification. This handles a package hash that already
appears in a preceding report dependency. The [Statistics oracle](statisticstrace.py)
then uses computed validator sets to cross-check the assignment bytes,
available-core mask, judgments
and counters. Counts describe the combined pass only. The oracle repeats
some operations.

The verifier compares C(4), C(5), C(6), C(8), C(9), C(10) and C(11) exactly
before substituting them in a separate mixed-state root calculation. It
also compares both validator rows, all core counters and the observable
service activity of C(13). Accumulation input dictionaries are absent.
Only the mixed-root calculation carries supplied accumulation suffixes,
unsupported service membership and other uncomputed chapters. This
replay checks the selected transitions without claiming full block
admission or execution of work packages.

Expected totals for each level on the eight families at the pinned revision
are 1,000 numbered steps and 1,000 mixed roots with zero skips.

| Check | Expected coverage |
| --- | --- |
| Seal and entropy proofs | 923 fallback seals, 77 ticket seals and 1,000 entropy proofs |
| Submitted tickets and markers | 132 ring proofs, 80 epoch marks and 7 winning marks |
| Judgments and availability | No dispute signatures, 4,128 assurance signatures and 634 newly available reports |
| Guarantees | 659 admitted, 170 in the previous rotation including 43 in the previous epoch |
| Credentials | 1,977 signatures including 129 archived occurrences, 1,820 reporter keys summed after per-block deduplication |
| Lookup links | 659 checked, including 222 immediate parents and 12 genesis references |
| Service activity | 906 computed keys, 614 supplied memberships and 4,560 supplied accumulation fields across 1,000 missing accumulation inputs |

The signed corpus does not exercise nonempty dispute votes or posterior
offender sets. Use the isolated dispute and Safrole cases and the focused
[Reports tests](../../tests/stf/reportcredentials.xlls) for those paths.
