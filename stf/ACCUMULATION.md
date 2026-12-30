<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Accumulation

## Eligibility

[Gray Paper v0.8.1 §12](../vendor/graypaper/text/accumulation.tex)
defines D, E, Q and P under History and Queuing.
Call `@queue.plan(config, slot, prior, incoming, space)` from
[the queue module](queue.xlls). Provide the prior decoded C(14)
ready rows and C(15) accumulated sets as `%QueueState`, the current
header slot and the ordered, newly available reports from Assurances.
Both state sequences must have exactly one row per epoch position.

Immediate reports have neither prerequisites nor segment-root lookups.
They form the first eligible prefix in supplied order. D merges sorted
prerequisites and lookup keys as a set. A dependency appearing in both
counts once. E removes accumulated packages and dependencies using all
prior history sets for the new deferred row. A report whose dependencies
are all in history still belongs to that row.

Q visits prior rows starting at `slot mod epoch`, wraps once, then visits
the new row. It first removes immediate packages and their dependencies.
Every wave takes all reports with no outstanding dependencies in that
order. Only the next wave sees the effect of this selection. A cycle or
missing package stays pending. Eligibility precedes expiration. The
checked report pipeline supplies distinct package identities. Q removes
later occurrences of a released package and P collapses duplicate hashes
within a wave without changing sequence order.

Supply disjoint caller-owned buffers in `%QueueSpace`.

| Field | Sufficient capacity |
| --- | --- |
| `reports` | One work-report slot per prior ready entry and incoming report |
| `queued` | One ready entry per incoming dependent report |
| `dependencies` | 32 bytes per surviving new dependency, at most eight per incoming report |
| `missing` | One 64-bit counter per prior ready entry and new queued entry |

The returned `%QueuePlan` borrows the report contents, report slots,
new ready entries and packed dependency bytes. The counter workspace
can be reused immediately. A malformed queue shape or hash set, invalid
dependency fields or short workspace returns `none`. Treat workspace
contents as scratch on failure. The helper assumes admission has already
checked report fields unrelated to scheduling.

Run `tools/native-xllc test tests/stf/eligibility.xlls -O0` and repeat
at `-O3` for [eligibility cases](../tests/stf/eligibility.xlls).

## Posterior queue and history

After execution call `@queue.finish(config, before, prior, plan, count, out)`
with the same prior state and unmodified plan, previous state slot and
number of reports actually accumulated. P forms the sorted unique set
of executed package hashes. C(15) shifts once per block and appends this
set, even if several slots were skipped. Retained sets borrow prior bytes.

C(14) replaces the current row with the new deferred row, clears skipped
rows, and preserves older unexpired rows. An entire epoch gap expires all
prior rows. E removes only the executed packages and dependencies from
surviving rows. An eligible report outside the actual prefix therefore
does not satisfy dependencies. Immediate reports never enter the deferred
row. These are the final queue equations under Final State Integration.

Provide separate epoch-sized `ready` and `history` buffers, one `entries`
slot per retained report and `bytes` for the new set and remaining
dependencies, 32 bytes per hash. All buffers must be disjoint from
each other and all live inputs. The result borrows this storage and
the original reports. A nonadvancing slot, excessive count, mismatched
epoch or short workspace returns `none`. Publish only a successful
result. No prior row is mutated.

Run `tools/native-xllc test tests/stf/queue.xlls -O0` and repeat at
`-O3` for [posterior cases](../tests/stf/queue.xlls).

## Gas reservation

[The budget functions](budget.xlls) implement the gas terms in
`eq:finalstateaccumulation` and `eq:accseq`.

* `@budget.initial(config, free)` takes the larger of the profile block
  floor and the per-core report ceiling times the core count plus the
  sum of the initial C(12) always-accumulate allocations.
* `@budget.prefix(gas, reserved, reports)` takes the largest whole
  prefix whose digest limits fit after reserving **all** pending
  transfer gas and free allocations. Zero-limit reports can fit even
  with no remaining gas. The first over-budget report ends the prefix.
* `@budget.remaining(gas, created, used)` subtracts actual consumption
  and adds the gas of newly created transfers only. Deferred existing
  transfers remain reserved in the next round.

All amounts are unsigned 64-bit gas. Invalid reservations, excessive
consumption and unrepresentable totals return `none`.
Run `tools/native-xllc test tests/stf/budget.xlls -O0` and repeat at
`-O3` for [budget cases](../tests/stf/budget.xlls).

## One parallel round

[The round planner](round.xlls) implements T and the input selection
in `eq:accseq`, `eq:accpar` and `eq:accone`.
Call `@schedule.round(view, gas, reports, pending, free, space)`
with the current service view, remaining gas, eligible suffix, pending
transfers and canonical always-accumulate dictionary. Only the first
round receives free allocations. All selection reads the same prior
journal prefix.

The planner reserves all pending gas before choosing whole reports.
It then partitions transfers in order. A transfer waits if the live
destination has a different supervisor already selected by reports,
privileges or earlier accepted transfers. It also waits if an earlier
accepted live destination is a different service supervised by the
new destination. Repeated destinations may share a round. A missing
destination still enters the processed sequence, as required by T.

Jobs are ordered by unsigned service ID. Each receives free gas plus
matching transfer gas and digest limits. Within a job, transfers keep
their accepted order. Operands keep report and digest order, including
multiple digests for a service. The caller retains the original accepted
sequence separately for transfer accounting.

Supply disjoint `%RoundSpace` slices for the unique jobs, accepted
transfers, deferred transfers, grouped transfer copies and one operand
per chosen digest. Jobs borrow the grouped slices, reports and original
memo backing. The returned round borrows those buffers until reused.
An impossible reservation, malformed state, overflow or short space
returns `none`. Treat all output space as scratch on failure.
Run `tools/native-xllc test tests/stf/round.xlls -O0` and repeat at
`-O3` for [partition cases](../tests/stf/round.xlls).

## Sequential accumulation

[The scheduler](schedule.xlls) iterates `eq:accseq` and derives the
nonzero service dictionary in `eq:accumulationstatisticsdef`.
Call `@schedule.run(view, initial, eligible, privileges, space, execute, context)`
with the computed initial budget, eligible reports and initial free
allocations. Each productive round consumes a whole report prefix,
accepted transfers or the initial allocations. Stop when no work fits.
Previously deferred transfers precede newly created ones.

The synchronous `%ExecuteRound(T)` callback receives private context,
a working journal, read-only jobs and an initially empty reply. Execute
all jobs from the same round state and merge selected effects into the
working journal. Return `ok`, one actual gas value per job in job order
and the surviving transfers in service and emission order. Gas must
include transfer charges. The scheduler rejects created transfer gas
above the total spent in that round. Supply a terminating, metered executor.
The callback must never invalidate a prefix retained by the caller.
Report a local failure by leaving `ok` false. Stage other effects in
disposable context until the complete schedule succeeds.

In addition to the round workspace, supply disjoint `%ScheduleSpace`
slices for the largest pending sequence, all processed transfers and
one nonzero total per service. Reply arrays must survive until the next
callback. Transfer memo backing must survive the schedule and any use
of the returned processed sequence. Every invocation may borrow its
input arrays only for the duration of that callback.

On success the service journal advances and the scheduler returns the
number of accumulated reports, processed transfers in execution order
and unsigned service-ordered totals for Statistics. Any local error,
invalid gas result or exhausted storage returns `none` without publishing
journal changes. Discard the workspace and callback context on failure.

Run `tools/native-xllc test tests/stf/schedule.xlls -O0` and repeat at
`-O3` for [scheduler cases](../tests/stf/schedule.xlls).

## Parallel account selection

[The conflict resolver](conflicts.xlls) implements N, M and the union
of new accounts in `eq:accpar`. Call `@parallel.accounts(view, effects)`
on the unmodified round journal. Supply one `%ServiceEffect` per selected
service with its ID, raw modified set and independent invocation journal
over the [same immutable snapshot](ACCOUNTS.md#parallel-invocation-state).
Keep every result alive through selection.

A competing write by the effective supervisor suppresses a service that
also modified itself. The test uses both raw modified sets and the
supervisor at round start. A self-supervisor cannot suppress itself.
Suppression flags are computed before merging any account. The caller
must retain gas and provisions even for suppressed invocations and
discard their transfers, control changes and yields.

For a new service the resolver compares the final selected account
domain with the round input. The funding account can be the only ID
marked by the new host call. A discarded or transient creation never
enters the posterior dictionary. Two surviving creations for the same
ID are ambiguous and fail closed. Existing account effects must come
from the service or its effective supervisor. On local failure the
destination journal stays unchanged and flags must be discarded.

Run `tools/native-xllc test tests/stf/conflicts.xlls -O0` and repeat at
`-O3` for [selection cases](../tests/stf/conflicts.xlls).

## Control selection

[The control resolver](control.xlls) applies X and R from `eq:accpar`.
Call `@parallel.control(config, prior, rows, assigners, queues)` after
account selection with aligned raw invocation results and effects.
The selected manager result determines the new manager and the
always-accumulate dictionary. For each owned role, a change by the
prior manager wins. Otherwise the prior holder can pass the role on.
The prior delegator determines staging and each prior assigner determines
its own authorization queue, regardless of reassignment. A suppressed
or unselected service contributes the prior control values.

Supply separate writable buffers with 4 bytes per core for assigners
and 2,560 bytes per core for the queues. They must be disjoint from all
live results and prior state. The returned control borrows those buffers
and the selected staging and dictionary storage. Retain all backing
until consumption and discard workspace on failure.

Run `tools/native-xllc test tests/stf/control.xlls -O0` and repeat at
`-O3` for [control cases](../tests/stf/control.xlls).

## Gas, provisions, transfers and yields

[The effects collector](effects.xlls) implements N, I and the output
union from `eq:accpar`, `eq:accseq` and `eq:finalstateaccumulation`.
Call `@parallel.effects(merged, slot, rows, space)` after resolving the
service changes. All raw invocations contribute actual gas and provisions.
Apply provisions only to matching live requests in the merged dictionary.
Skip dropped requests and ejected services. Surviving transfers retain
service and emission order.

Start the output log empty and reuse it across rounds. C(16) and the
history commitment use the same set of service/hash pairs in ascending
numeric service order. For distinct hashes of one service we interpret
the conversion from a set to a sequence as lexicographic ordering on
the 32 hash bytes. Only identical pairs collapse. The pinned traces
have no same-service tie within a block, so focused tests cover this case.

Supply one gas slot per job, transfer slots for all surviving emissions
in the current round and log slots for all distinct outputs in the block.
The log borrows original yield storage. Transfers borrow memo bytes.
Keep invocation scratch alive and disjoint from all destination buffers.
On failure discard the workspace. The service prefix is unchanged.

Run `tools/native-xllc test tests/stf/effects.xlls -O0` and repeat at
`-O3` for [effect selection cases](../tests/stf/effects.xlls).

## Executing the schedule

[The parallel transition](parallel.xlls) supplies the scheduler callback
for `eq:accpar`. Call `@parallel.run(view, input, gas, eligible, space)`
with the current configuration, slot, entropy and control state, the
initial block budget and reports in accumulation order. Each invocation
runs [Accumulate](ACCUMULATE.md) against the same snapshot for its round.
Account conflicts are resolved after all invocations finish. The next
round sees the merged service journal and updated control state.

Provide disjoint storage for all parts of `%ParallelSpace`.

* Reserve one frame per invocation across the entire schedule, including
  repeated services. Each frame owns its scratch, journal and arena.
  Include up to two private 2,564-byte Assign versions per core in
  each invocation’s control storage, in addition to Bless and Designate.
  The transient page pool can be reused after each synchronous call.
  Keep each frame live for any retained outputs, control fields and transfers.
* Reserve [snapshot storage](ACCOUNTS.md#parallel-invocation-state) for
  the prior dictionary and peak live key count while replaying retained
  journal changes, including temporary peaks between round boundaries.
  Results, service effects, gas rows and outgoing transfers
  are reused each round. The output log holds distinct pairs across all
  rounds. The scheduler requires its own separate space as described above.
* Supply 2,564 control bytes per core per productive round for the
  assigner and the 80 authorization hashes. The returned state can still
  borrow from earlier rounds and from the initial state.

Only success advances the caller's journal. The result carries final
control, execution counts, processed transfers, service statistics and
the ordered accumulation outputs. Discard all scratch on failure.
A guest trap selects the checkpoint according to Appendix B. A host
error aborts the schedule and propagates through the callback.

Run `tools/native-xllc test tests/stf/parallel.xlls -O0` and repeat at
`-O3` for the [checkpoint and retry test](../tests/stf/parallel.xlls).

## Accumulation and preimage integration

[The transition](accumulation.xlls) implements
`eq:finalstateaccumulation`, `eq:accountspostaccdef`, the last-accumulation
update and preimage integration. Pass a fresh service journal over the
complete prior service map to `@accumulation.run(base, input, space)`. Include
the prior slot and queue state, the current invocation parameters, the
newly available reports and the lookup extrinsic. The prior state must
already be well formed and the current slot must advance.

Only the executed prefix contributes to the new history set. A nonzero
statistics triple updates the last-accumulation slot if that account
still exists, including services with digest work and zero gas usage.
Submissions must match pending requests in the original map. They are
installed only if still pending after the service updates.

Supply separate queue planning and result buffers and the execution
workspace described above. Size its snapshot for the prior dictionary
and peak live key count during replay, including the final journal
and the map after installing submissions. Reserve journal changes and bytes for
last-accumulation updates as well as merged effects. The final record
array must fit the post-execution map plus all retained submissions.
Provide five time bytes for a nonempty extrinsic. Retain all input,
journal and scratch backing while using the result.

The returned records preserve untouched entries. Keep the sixteen
positional chapters separate. The enclosing transition combines the
updated chapters with the service records before computing the root. Failure publishes no state.
Discard all scratch and journal storage on failure.

## Downstream chapters

[Finalization](finalize.xlls) connects Accumulation, Authorization,
Recent History and Statistics. Use `@finalize.run(cfg, block, base, input,
space)` after validating the block and deriving Safrole, Disputes,
Assurances and Reports. Provide the original prior slot, queues, control,
pools and validator statistics, corrected parent history, current entropy,
current active validators, admitted reporter keys and newly available
reports. Use the same signed block throughout.

The transition consumes the new authorizer queues and the original
guarantees. Recent History commits the selected output set, the signed
header and the package map. Core activity receives all newly available
reports, while service activity receives the executed digest, gas and
transfer totals. Supplied preimages contribute to both validator and
service activity.

Provide the Accumulation workspace plus one pool and 256 pool bytes
per core, [Recent History storage](HISTORY.md) and [Statistics storage](STATISTICS.md).
Keep the workspace object itself live because it owns the signed header
hash and MMR digests. Publish only a complete successful result. On any
failure discard all temporary storage and preserve the original state.

Run `tools/native-xllc test tests/stf/finalize.xlls -O0` and repeat at
`-O3` for [Full and Tiny serialization and rollback](../tests/stf/finalize.xlls).
