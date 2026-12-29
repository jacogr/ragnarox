<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Unfused instruction census

Run on merged `master` from the repository root with the
[benchmark prerequisites](../PERFORMANCE.md). The diagnostic uses the
gas-metered interpreter with `PVM_FUSION=0`. It counts each handler on
entry, including successors reached by tail calls. Only the diagnostic copy retains `unlikely`
after metering so every original instruction has a dispatch site. The reference for the experiment is `7edad93`. Reproduce the
selection at the revision recorded in the report.

```sh
make setup
PYTHONPATH=verification/pvm python3 -m unittest pairs.test_report
python3 verification/pvm/census.py
```

Record `build/verification/pvm/census/training/summary.md` and the selected
families on [#192](https://github.com/jacogr/ragnarox/issues/192) before
running `python3 verification/pvm/census.py --holdout` at the same revision.
The latter writes to `validation/` and never calls the ranking function.

## Evidence

The [runner](../census.py) stages the interpreter and locked drivers under
`build/`. It adds one scan on binding and a counter callback before
each handler call. A repeated slot identifies a lazy retry. Even a jump
back to the current instruction must first enter a separate debit slot. The scan uses the actual decoder and terminator table.
The drivers run one fresh request per case, check the original outcomes and
discard timings. Initializers and the independent reference execution stay
outside the counts. Checked fallback fails the run. The ordinary links and
workflows have no probes.

Each raw trace header records case, debit count, same-slot retry count and
wire hex. The remaining columns are PC, next PC, opcode, A, B, D, terminator
flag, operation count and incoming sequential edge count. A debit clears the
predecessor. A lazy retry preserves it until the predicate executes. A host
reply can resume an adjacent instruction inside a block. Neither side of a
host call is eligible. Compare ordinary operation counts by excluding
executed markers.

`census.json` includes SHA256 digests, counts by ordered opcode pair,
family counts and competing overlapping families. Static and executed counts
include every adjacent pair inside a block. RAW, WAR and WAW count static
read-after-write, write-after-read and write-after-write dependencies.
Alias counts include a destination used as its own input. Conditional moves
read their old destination. Liveness is conservative within a block, with
all registers observable on exit, interruption or fault. The first result
counts as live past the second when its register may survive that write and is
live afterward. Both effects must be preserved even when liveness suggests
a value could be discarded. An interior entry can expose it.

## Selection

Follow the [predeclared rule](https://github.com/jacogr/ragnarox/issues/192#issuecomment-8146865463).
Both operations must belong to the exhaustive non-faulting register classes
in [report.py](report.py). The second must consume the first destination.
Each family combines two classes, independent of PC, literal, register number
and workload. Conditional transfers, markers, memory operations and host
calls cannot participate. The denominator includes all original instructions.

Collapse identical code and masks. Count each compiled origin once across
entry points and input sizes. Treat the synthetic cases as one origin,
averaging its distinct opcode and register templates equally. For each
family alone, pack left to right, skipping a candidate if the preceding
chosen pair owns its first slot. Rank by number of covered origins, then
by mean fraction of static slots saved across origins including zeros,
then by ascending family name. Take the first three with at least two
origins. All remaining families stay deferred.

Pack the selected union with the same leftmost rule. The `joint` totals
record static pairs and the sum of observed edges at those exact sites.
One removed dispatch per traversed pair is an estimate. It excludes
changes to admission, code size and time.
Dynamic frequency has no vote.

## Independent validation

All 106 RV64 ELFs under the pinned PolkaVM `guest-programs/riscv-tests/output`
are reserved for validation. [heldout.py](heldout.py) verifies the sorted
paths and input digests. [heldout.rs](heldout.rs) follows the pinned
`run_riscv_test` unoptimized JamV1 profile with one mapped stack page
for the snapshot driver. SP starts at zero. Each program must return
through the sentinel and match the reference registers, gas and memory.
The tests share generator and startup code, so their frequencies cannot
establish independent training breadth.
