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
