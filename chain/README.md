<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Accepted fork history

Use `<rx-chain:history>` after a successful signed state transition and
posterior root calculation. The caller serializes access and retains all
borrowed bytes unchanged, together with the caller-owned entry array.

Initialize with `@chain.start` using the agreed genesis header and state
root from [Header](../vendor/graypaper/text/header.tex). Genesis occupies
entry zero and starts finalized and audited. No verified slot sealer
exists for genesis, so it contributes zero tickets.

Pass `@chain.accept` the exact signed header, computed posterior state
root, schedule entry verified by Safrole and concatenated 32-byte hashes
of reports actually accumulated in this transition. Omit reports merely
made available or queued. Empty bytes mean known empty accumulation.
The sealer is the 32-byte fallback key or the 33-byte winning ticket.
The history retains its class. Only accepted transitions may enter this
interface. Network input must first pass block and state verification.

Parent links require both the signed parent digest and its posterior
state commitment. Insert parents first, even for an alternative fork.
A retry with the same signed header and transition facts returns the
existing index. A contradictory root or other inconsistent metadata
fails without replacing it. The caller must resolve missing ancestry,
conflicting transition results and capacity failures before relying on
a complete view. Retry with additional storage by copying the populated
prefix in order and replacing the entries slice.

[Best Chain](../vendor/graypaper/text/best_chain.tex) counts the inclusive
ancestor set defined in Header. Every ticketed child increments its
parent's score. Skipped slots and fallback seals contribute zero. Distinct
accepted headers in one slot flag both entries even when the authors or
parents differ. Keep this evidence when the selected head changes.

Run `tools/native-xllc test tests/chain/history.xlls -O0` and repeat at
`-O3` for ancestry, duplicates, competing headers and capacity handling.

## Best head and vote targets

Use `@chain.select` from `<rx-chain:selection>` with one complete
`%ChainAudit` for every accepted entry after genesis, in insertion order.
Each view must originate from [audit opening](../audit/README.md) with
the prior electorate of that exact transition. Admit votes and
announcements through the verified observation interfaces only. Keep the
observations and local readiness current even for forks outside the
finalized subtree. The caller retains all evidence and reruns selection
on each change, including late votes. A missing log or mismatched view
leaves selection unavailable. An empty set of newly available reports
still requires an opened view.

Provide separate scratch slices of ranks and tie indices with room for
the entire history, plus one borrowed byte descriptor per distinct report
that reaches the negative threshold. Discard all scratch after failure.
A successful selection borrows its tie indices until the next use of the
workspace. Keep selection, local tie policy and target extraction within
one immutable snapshot.

* A single verified view must reach the [Auditing](../vendor/graypaper/text/auditing.tex)
  threshold of at least one third negative. Votes from different views
  never add together. A report digest at that threshold disqualifies
  branches where that report was actually accumulated, starting at its
  accumulation block. Availability alone cannot establish that fact.
* The finalized anchor must be an inclusive ancestor. Both sides of any
  observed unfinalized same-slot conflict and their descendants are
  ineligible. A later conflicting header cannot displace finality.
* With `strict = false`, the GP audit condition applies to the candidate.
  With `strict = true`, a conservative local voter additionally requires
  every unfinalized ancestor to be audited. Only genesis is intrinsically
  audited. An unaudited finalized anchor cannot itself be selected, but
  audited descendants remain reachable. If no head qualifies, the best
  set is empty and `@chain.latest` returns absence. A finalized accumulation
  conflicting with verified evidence separately sets `conflict = true`
  and withholds all candidates.
* The result lists **all** maximum-score entries, including fallback
  descendants tied with ancestors. `@chain.latest` is an optional local
  preference for the latest slot among those ties. `@chain.target`
  supplies its signed header, header hash and exact posterior root. The
  hash borrows the entry array.

Use `@chain.advance` only with an independently verified finalization.
It checks the three target fields and descent from the old anchor. It
does not authenticate GRANDPA proofs or implement local voting. Recompute
selection immediately after changing the anchor. Preserve it and stop
voting on a finality conflict.

Run `tools/native-xllc test tests/chain/selection.xlls -O0` and repeat at
`-O3` for fork policy, equivocations, evidence changes and finalization.

The [signed fork integration](../verification/chain/README.md) exercises
Tiny and Full transitions with independent state root checks.

## Pinned local reads

Call `@query.read` from `<rx-chain:query>` between commits with the validated
genesis hash and unmodified `%Heads` from `@storage.heads`. Keep that input
storage disjoint from the output. The query checks the catalog profile,
genesis, revision, eligibility and both complete targets in one read
transaction. It returns an owned page after the transaction ends.

Pass an empty hash and zero depth for heads. For a branch, supply a 32-byte
signed header hash and a depth of 1 through 16 including the target. Each
result identifies its header, slot, parent and posterior root. When `more`
is true, the last parent is the next selector. Keep the same pin for
pagination. Only the finalized field identifies the node's finality anchor.
Best and other retained blocks are local observations. No proof of finality
is inferred from slot order.

Only `Ready` publishes a page. `Invalid` rejects malformed selectors, `Busy`
means a read session could not start, and `Stale` requires a fresh pin.
`Unknown` covers an absent target, including history that may have been
pruned. `Unavailable` includes a broken ancestry edge, incompatible genesis,
failed read or finish, or a link exceeding the 4096-byte Tiny buffer.
No failed lookup falls back to the current head.

After setup run `python3 -B verification/mcp/query.py --level 3` for native
fork, revision change, nested transaction and exact-head reopen checks.

### State at exact targets

`@query.state` in `<rx-chain:statequery>` takes the same node pin and an
explicit target hash. Pass an empty second selector to read the single
31-byte key `lo`. Inspect `rows[0].after.present` before using its byte
offset and size. Present empty values have size zero. Only a verified
full map can establish absence. Missing records or unsupported light
evidence yield `Unavailable`.

Supply two hashes to compare the inclusive interval from `lo` through
`hi`, even across forks. Read `diff.count` rows with independent before
and after presence flags. When `diff.more` is set, resume at `diff.next`
inclusively with the same pin, targets and upper bound. Each page scans
at most 32 keys, returns up to eight changes and charges 16384 bytes for
keys and both values, including unchanged entries. A first row over
budget yields `Unavailable` to avoid a cursor that cannot advance.

The caller supplies separate scratch and output. Each complete Tiny record
is limited to 131072 bytes and 256 entries. A point value is limited to
16384 bytes. Each snapshot ends before comparison and the revision is
checked again before publication. All returned offsets refer to the
page's own byte array. Discard the page on any status other than `Ready`.
