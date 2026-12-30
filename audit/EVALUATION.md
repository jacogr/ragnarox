<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Evaluating an available report

Use `@audit.evaluate` with the config and immutable block from
`@audit.open`, the selected core, an initialized erasure field and a
historical service view. The caller must establish the view's completeness
and provenance. Set `complete` only when the view can answer every lookup
at the specified header, state root and slot. The evaluator checks all
three against the accepted report. A complete view can establish absence
of an authorizer. A partial database cannot.

Supply the canonical report bytes and optionally a direct bundle and a
threshold of distinct proven audit shards. Keep these inputs and the
historical view disjoint from all writable recovery and execution storage.
A matching direct execution suffices for a positive result. On any other
direct outcome the evaluator attempts recovery using the report's original
shard count, which can differ from the current validator count.

Only authenticated reconstruction can support a negative judgment. Examples
include nonzero padding, a different package hash, unproven imports, failed
authorization or a different canonical report after ordered execution.
A refinement error is an item result and participates in the comparison.
Missing or untrusted evidence, a substituted report, incomplete state and
insufficient local scratch leave the result pending. Retry with corrected
inputs or larger buffers. Discard all intermediate workspace contents.

Call `@evaluation.verdict` against the same accepted block and core before
signing. A present false value means invalid. Absence means withhold a
judgment. The returned evaluation owns its block and report digests and
is trusted local state. Never accept a peer's evaluation as a local result.

The offline work test exercises parity recovery, retry and report comparison.
Run each command with both `-O0` and `-O3`. The Full case runs separately
on merged master.

```sh
tools/native-xllc test tests/work/offline.xlls -O0
tools/native-xllc test tests/work/offline.xlls -Dwork_full -O0
```
