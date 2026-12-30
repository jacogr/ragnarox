<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline transition verification

Supply a local [JAM v0.8.1 vector checkout](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
(CC0-1.0). Run the offline suite on master after setup. These checks use
temporary native libraries under `build/` and never fetch vectors.

## Authorization

```sh
python3 -B verification/stf/test_authorization.py
python3 -B verification/stf/authorization.py /path/to/jam-test-vectors
```

The [component verifier](../codec/components.py) authenticates and frames
five cases per profile. Only this adapter projects the STF input prefix
into a slot and guarantee fields. The transition receives prior C(1) and
the supplied posterior C(2). These isolated cases have identical prior
and posterior queues. The runner compares the resulting C(1) to the
supplied bytes, checks all queue bytes after execution and counts the
first matching authorizer per guarantee. Expect five exact pool sets,
five unchanged queue sets and five removals in each profile.

The tiny block path decodes the original signed block and uses its header
slot and guarantee reports directly. Neither path runs authorizer code,
checks signatures or computes accumulation.

## Partial replay of tiny traces

Run the [isolated history cases](../../stf/HISTORY.md) and joint checks on
master with the same pinned vectors. Include the JSON and binary traces.

```sh
python3 -B verification/stf/test_history.py
python3 -B verification/stf/history.py /path/to/jam-test-vectors
python3 -B verification/stf/test_replay.py
python3 -B verification/stf/replay.py /path/to/jam-test-vectors
```

The runner authenticates each family using the [trace manifests](../codec/traces.py)
and independently frames the signed block with the supplied raw state bytes.
Genesis anchors the first pre-state. Every numbered step uses the original
signed block and prior chapter values.

| Computed entry | Other supplied inputs |
| --- | --- |
| C(1) authorization pools | Posterior C(2) queues, header slot and guaranteed authorizers |
| C(3) recent history | Posterior C(16) outputs, signed header including prior root and reported packages |

Neither transition receives its target entry. The runner compares each
result with the supplied posterior encoding and substitutes both computed
entries into a copy of the posterior map. It then rebuilds the trie and
compares the root with the supplied posterior root. All other entries,
including the products of accumulation, come from the trace.

Counts include steps with changed queue bytes, individual pool removals,
history evictions, steps with nonempty accumulation outputs and reported
package pairs. A mismatch stops the run and identifies the failing step.
Expect 1,000 successful steps across eight families, with no skips.
This is partial transition coverage. It does not execute accumulation,
verify signatures or establish complete block validity. The pinned corpus
provides no full-profile traces.

On master `54b8cab`, the pinned isolated checks reproduced all ten pool
sets and eight histories. The joint preflight and an independent replay
with a Python trie each matched 1,000 C(1) values, 1,000 C(3) values and
1,000 rebuilt roots. Both counted 659 pool removals, 659 package pairs,
944 history evictions, 140 nonempty output logs and zero queue changes.
The [focused authorization tests](../../tests/stf/authorization.xlls)
exercise changed queues separately.

## Isolated statistics

Use the same pinned offline checkout at `3044cc34256adc5fad4699935d04c24a41e7e5cd`.

```sh
python3 -B verification/stf/test_statisticscases.py
python3 -B verification/stf/statisticscases.py /path/to/jam-test-vectors
```

The [runner](statisticscases.py) checks SHA-256 over sorted checksum lines
for the eight original files in each profile. It frames the binary input,
prior counters, context and expected counters using the paired JSON.
Only the input, prior counters and unchanged context enter the transition.
The prior slot is supplied separately from the input slot. The two
validator sequences are compared byte for byte. Expect four pairs in
each profile, with one full-profile resize and no tiny resize.

The supplied `curr_validators` are the posterior active set, even in
the pre-state. Reporter lookup is conditional on those keys. These
fixtures supply no previous rotation or offender context. Their repeated
core-zero guarantees contain zero-shard placeholder reports and a zero
slot. The [fixture adapter](statisticscases.xlls) requires the production
decoder to reject each placeholder, then checks the exact 397-byte report
and slot before reading credentials. It assumes admitted activity and
does not validate signatures. Zero core rows and an empty service map
complete the prior C(13) encoding for the shared codec. The runner checks
and removes this synthetic suffix. These cases cover only validators.

Preflight on merged master `8f64032` matched all four tiny and four full
pairs, including the full-profile resize.

## Tiny statistics inputs

```sh
tools/native-xllc test verification/stf/statisticsinputs_test.xlls -O0
tools/native-xllc test verification/stf/statisticsinputs_test.xlls -O3
```

The [input adapter](statisticsinputs.xlls) assumes admitted signed blocks
and verdicts. It resolves credentials in the current or preceding
four-slot rotation. Only a rotation crossing a twelve-slot epoch uses
archived keys. It rejects filtered signers. Signer counts include repeated
occurrences before membership checks. Each assured prior assignment must
survive judgments. A matching bad or wonky verdict clears it. Newly
available reports require votes from strictly more than two thirds of
the prior validators. Synthetic tests exercise the tie, cleared and
missing assignments and both rotation cases without trace dependencies.
