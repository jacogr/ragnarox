<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline transition verification

Supply a local [JAM v0.8.1 vector checkout](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
(CC0-1.0). Run the offline suite on master after setup. These checks use
temporary native libraries under `build/` and never fetch vectors.

See [Reports](REPORTS.md) for isolated admission and combined signed replay.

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

## Isolated assurances

```sh
python3 -B verification/stf/test_assurancecases.py
python3 -B verification/stf/assurancecases.py /path/to/jam-test-vectors --level 0
python3 -B verification/stf/assurancecases.py /path/to/jam-test-vectors --level 3
```

The [runner](assurancecases.py) authenticates separate manifests for
the tiny and full directories using SHA-256 over sorted checksum lines.
It independently reconstructs all JSON fields on the wire and checks
the entire original binary. Only the assurance sequence, header fields,
prior assignments and two supplied validator sequences enter the
[adapter](assurancecases.xlls). No dispute extrinsic is present, so the
supplied assignments serve as ρ†. No new guarantees enter the result.

The isolated projection preserves invalid indices and ordering for
production admission. The prior set uses the normal C(8) decoder. The
adapter reads each complete posterior tuple and supplies only its count.
Tiny includes a six-to-three resize outside Safrole. Full includes a
1,023-to-six resize. Neither path changes block or state decoding.

Each core has a dedicated assignment and report destination. The adapter
supports up to 341 prior digests in total. Decoding errors and output
staging failures abort the run. On success compare all ordered reports
and every assignment byte with the supplied result. On rejection check
unchanged destinations and an unchanged fixture state. Error labels are
authenticated metadata. The optional production result independently
establishes acceptance or rejection only.

Expect five accepted and six rejected batches in each profile. The tiny
successes include 18 signatures and four available reports. The full
successes include 3,069 signatures and 49 available reports.

Preflight at merged master `730702a` reproduced all 22 outcomes and these
exact counts at both optimization levels with no skips.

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

The [input adapter](statisticsinputs.xlls) assumes admitted guarantees.
It resolves credentials in the current or preceding
four-slot rotation. Only a rotation crossing a twelve-slot epoch uses
archived keys. It rejects filtered signers. Signer counts include repeated
occurrences before membership checks. Each assured prior assignment must
survive judgments. A matching bad or wonky verdict clears it. Newly
available reports require votes from strictly more than two thirds of
the prior validators. Synthetic tests exercise the tie, cleared and
missing assignments and both rotation cases without trace dependencies.

## Tiny signed judgments, assurances and statistics

```sh
python3 -B verification/stf/test_statisticstrace.py
python3 -B verification/stf/statisticstrace.py /path/to/jam-test-vectors --level 0
python3 -B verification/stf/statisticstrace.py /path/to/jam-test-vectors --level 3
```

The [runner](statisticstrace.py) uses the authenticated raw block framing
above. The [native bridge](statisticstrace.xlls) receives the signed block,
prior C(5), C(8), C(9), C(10), C(11) and C(13), and supplied posterior
C(8) and C(9) validator sets. The host withholds all three targets.

1. [Dispute processing](disputetrace.xlls) checks the header offender
   marker, constructs C(5) and corrects prior C(10) to ρ†. Only the
   computed offender set influences reporter eligibility.
2. [Assurance processing](../../stf/ASSURANCES.md) authenticates every
   assurance using the prior keys and header parent. It produces ρ‡
   and ordered reports. [Identity checks](assurancetrace.xlls) compare
   each complete report with its surviving ρ† entry, require increasing
   core indices and confirm each position cleared in ρ‡.
3. The trace supplies admitted incoming guarantees. Install these only
   on vacant cores in a copy of ρ‡, using the header slot as the
   registration time. Compare exact final C(10) separately from C(5).
4. Feed the original available report sequence into statistics. Compare
   returned core membership independently with the supplied C(13)
   popularity counters. Six prior validators require at least five votes.
   Neither intermediate assignment array is supplied by the trace.

Signature counts cover assurances, verdict votes, culprits and faults.
Signer counts for incoming guarantees are credential occurrences only.
No guarantee signature, header seal or validator transition is verified.
The pinned signed blocks contain no verdicts. Only synthetic tests and
isolated dispute cases exercise the judgment branches.

The bridge reserves 256 preimages, two guarantees, 32 digests per report
set, six assurances, 16 verdicts and 512 prior services. Oversized inputs
stop the replay. The 288 output slots cover every submitted service
and digest even with no overlap. The native scratch and three output
buffers each hold 1 MiB. The level selects the transition build only.

The direct comparison checks both validator sequences, both core rows
and the eight provision and refinement counters per service. Missing
computed keys and unexpected nonzero observable counters fail the check.
The traces omit the accumulation dictionary for each block. Count three
unsupported fields per supplied row and report target-only keys separately.
Those keys must have zero observable activity. Their membership cannot be
verified independently, even if all three accumulation counters are zero.

The separate **mixed root** check carries just these keys and the supplied
accumulation suffixes into the computed C(13) chapter. Substitute
C(5), C(10) and the mixed C(13) and retain all other supplied chapters.
This check does not establish full execution.
The [preimage checks](../../stf/PREIMAGES.md) use separate
[isolated](preimages_cases.py) and [trace](preimages.py) commands.
Their conditional predictions about post-transfer requests do not feed
statistics. Provision counts use submissions exactly once.

Preflight on merged master `285fac8` matched all three comparisons and
1,000 mixed roots at both optimization levels with no skips.
The [dispute adapter](#signed-dispute-projection) consumes prior state
and validates the marker. It receives no target chapters. On the pinned
1,000 tiny steps, expect 80 epoch changes, 1,977 incoming credentials
including 129 archived occurrences, 634 newly available reports,
117 submissions and 659 incoming guarantees. The corpus contains 4,128
assurance signatures and no verdict, culprit or fault signatures. The
mixed roots retain 614 unsupported service memberships and 4,560 supplied
accumulation fields alongside 906 computed service rows.

## Isolated disputes

Run separately on merged `master` after `make setup`. Use the same
[v0.8.1 snapshot](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/disputes)
as the other STF checks.

```sh
python3 -B verification/stf/test_disputes.py
python3 -B verification/stf/disputes.py /path/to/jam-test-vectors
```

[disputes.py](disputes.py) checks SHA-256 manifests over all paths
and file contents separately for 40 tiny and 42 full binary/JSON pairs.
It reconstructs each binary including both entire states, votes, error
codes, marker order, validator metadata and the exact end of input.
The native bridge receives only original spans of the extrinsic and
prior state. No expected marker or posterior bytes enter the computation.

For 14 tiny and 15 full successes require the exact counted offender
marker, all four C(5) sets and every ρ† option. Require unchanged C(8),
C(9) and C(11) in the fixture. The remaining 26 tiny and 27 full
examples must reject and preserve the entire sentinel destination.
The runner also checks that the original state is unchanged in these
negative pairs. Fixture error codes describe the expected failure,
without prescribing the order in which production checks must reject.
Only impossible vote counts can reject at the codec boundary.

### Conditional assignment coverage

Only `progress_invalidates_avail_assignments-1` in each profile has
occupied positions. All 2 tiny and 341 full prior assignments have
zero erasure shards and empty guarantee credentials. The bridge
supplies 341 digest slots for at most 341 one-digest reports. It requires
strict C(10) rejection, then checks each original report separately
with the strict report decoder and room for all 16 possible digests.
The Python adapter fixes every dummy field except the package hash and position, including the output bytes,
service, gas and both timestamps. The native adapter frames the original
wire spans, hashes the report alone with Blake2b-256 and calls the
same `@disputes.cancels` decision as production. No bytes are repaired
or re-encoded before hashing. It copies each surviving assignment
verbatim and emits an empty option for a cancellation. There is one
cancellation per profile. This checks decision matching and retention
conditionally on those dummy spans. It provides no positive coverage
of admission for those reports or guarantees. The other 80 inputs
have only absent cores. Successful ones exercise the strict assignment
reader, transition and writer. The focused STF tests cover cancellation
of valid wire reports.

## Signed dispute projection

[disputetrace.xlls](disputetrace.xlls) takes the decoded tiny block,
prior C(10), prior C(5), C(8), C(9) and C(11). It derives ρ† and
serialized C(5) through production admission including the header
marker check. The caller supplies disjoint assignment slots, scratch
and output bytes. It compares the computed C(5) with the target outside
the bridge. Pass ρ† to assurances before considering new guarantees.

```sh
tools/native-xllc test verification/stf/disputetrace_test.xlls -O0
tools/native-xllc test verification/stf/disputetrace_test.xlls -O3
```

The synthetic block places the five signed votes from CC0 tiny
`progress_with_bad_verdict_without_culprits-1` in a previous-epoch
context. The test checks the exact bad set, swapped validator sets,
a modified last signature and one byte less than the required output.
It counts as synthetic coverage separately from signed trace replay.

## Complete signed block replay

On master, after setup and the [pinned trace download](../trie/README.md),
run both native configurations from the repository root. Link the same
offline [Bandersnatch verifier](../crypto/README.md) used for Safrole.

```sh
python3 verification/stf/blockreplay.py build/conformance --level 0
python3 verification/stf/blockreplay.py build/conformance --level 3
```

[The offline driver](blockreplay.py) checks the JSON and binary manifests
at jam-test-vectors `3044cc34256adc5fad4699935d04c24a41e7e5cd`. It
restarts at each of the eight Tiny genesis states. For each of the 1,000
numbered blocks it skips the byte size of its own computed prior map,
decodes the signed block extent and uses the signed slot as the inclusive
ceiling. No later snapshot or expected length is an engine input. The
driver hashes the files at preflight and parses each numbered JSON only
after applying that block. It stops
at the first differing key or root and verifies both raw state envelopes.
Before the first fallback block it also rejects damaged links, commitment,
seal, truncated and extended input and a stale ceiling. Each rejection
must preserve the complete engine state for the next attempt.

For independent verification, call `native(out, root, level)` with a
fresh existing build directory, the pinned SRS root and `"-O0"` or
`"-O3"`. The engine only reads the SRS from that root.

* `engine.start(genesis_header, genesis_state)` resets the archive and
  returns the recomputed root. Use signed header bytes and a dictionary
  mapping exact 31-byte keys to immutable byte values.
* `engine.step(block, ceiling)` takes signed block bytes and a slot
  ceiling. It returns a fresh map and its computed root. The engine
  retains its own map and up to 24 exact signed headers newest first.
  It raises `ValueError` on rejection without advancing the chain.

The [native adapter](blockreplay.xlls) uses the [production transition](../../stf/TRANSITION.md).
All invocations run synchronously. Each retains independent effects and
journal storage. Only the transient page pool is reused after each call.
The initial image needs at most 77,824 pages from the three 24-bit areas,
65,535 extra pages and one argument page. Each additional page costs at
least 121 gas. The pool covers that bound plus the initial gas budget
divided by 121, capped at the entire 32-bit page domain. The driver
can retry with larger local storage for effects and serialization.
Exhausting verifier workspace is a local failure and never changes
guest gas or commits an incomplete map.

The [signed forks](../chain/README.md) also use
`native(out, root, level, full=True)`. Run each profile in a separate
process for its matching Bandersnatch setup. The Full image retains up
to 14,400 headers and sizes the validator, core and epoch arrays for
Full. Its synthetic chains carry no work. The replay workspace still
limits the prior backlog to 24 ready entries and 384 queued digests.
The trace extent helper `@rx_extent` and historical driver remain Tiny only.

### Accepted sealer and execution prefix

A successful `Engine.step` still returns the complete map and root.
It also preserves `Engine.sealer` and `Engine.accumulated` from the
[accepted transition](../../storage/transition.xlls) as independent
byte strings. Genesis clears both. Rejection preserves both.

The [Tiny comparison](transitionfacts.py) checks the selected item
against posterior C(4). It locates canonical reports in each original
block using the package prefix and signed credential suffix, then
matches their digests to the newest C(15) package set. This checks
membership and multiplicity. C(15) does not retain execution order.
The [storage test](../../tests/storage/facts.xlls) checks order and
scratch lifetime separately.
