<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Applying GRANDPA evidence

Use one serialized local writer as described in [external signing](SIGNING.md).
Complete or time out the signing attempt, drain intake and decide on
publication before any progression. Keep the chain, verified audit
views and [authority history](AUTHORITY.md) immutable throughout a
decision. Pass heads read into separate storage at the exact revision.
Use disjoint working buffers except where explicitly allowed below.

## Start and restore

Initialize a new trusted genesis only once with `@decision.start`.
Supply the complete accepted prefix and an eligible selection. On
restart, rebuild that prefix from admitted transitions and state maps,
locate the exact stored finalized anchor and call `@finality.replay`.
Refuse activation on failure.

Replay walks [journal](../storage/PROGRESS.md) links from newest to
oldest. For each adjacent pair it reconstructs the predecessor's set
on the accepted branch and checks the successor's proof under that
set. It compares the ordered authority digest, both finalized commitments,
the round movement and retained ballots. The walk must terminate at
genesis in set zero, round one. A historical commit is independently
verified without requiring a current local signing step. A newly unsafe
union stops replay. Historical validation cannot authorize fresh signing.

Live operation repeats this same walk at the exact heads revision before
each signing request, after draining the queue before publication, and
before ordinary progression, delayed or current commits and catch-up.
A late ballot can affect a link older than both live rounds. A failed
walk blocks these actions without rolling back the anchor. Continue
retaining authenticated evidence and inspecting the selector while halted.
This conservative check costs a full journal walk per decision.

## Exact ballot verification during warm replay

Use `@finality.replay` for every restart. It independently verifies each
retained signature during decode and tally. After activation,
`@finality.warm` walks the same journal and checks every authority prefix,
proof, link and round. It may reuse a local signature check during the
immediate tally for a Tiny Commit or Next. It may compare a freshly read
Commit ballot with a verified ballot from the immediately newer Next.
Catch-up, external inputs and the public `@finality.tally` keep independent
verification. Every invocation starts fresh.

Direct calls to `@voting.snapshot`, `@decision.next`, `@decision.attempt`
and `@vote.build` use the warm historical walk. This includes
`@decision.apply` and delayed and incoming catch-up operations that
delegate to `@decision.attempt`. Only ordinary historical Commit and
Next links are eligible. The current packet, its combined observation,
historical Catchup links and the catch-up union all retain independent
verification. The two unsuccessful draft paths in `@vote.decide` also
use the warm walk. Restore, repair and finalized segment reads keep
`@finality.replay`.

For a six-position Tiny electorate, the stored tally owns a private arena
for one read and both phases. Each successful decode copies its original
RXGV1 bytes and all six ordered keys before another store callback.
Only successful transaction completion publishes the complete copy to
the private tally. A failed read or finish still refuses the operation.
No caller-supplied copy can authorize a vote.

Rebuild the canonical message once under the current configuration and
enabled key. Check every ordered key, message length and byte, and the
signature against that row's copy. The message binds genesis, set,
round, phase, voter, signed header and posterior root. A mismatch retires
the copy and verifies the rebuilt message normally. All target, duplicate,
equivocation, scope and support checks still run. The caller must keep
chain and authority data immutable and provide disjoint buffers as above.
Overlap between message scratch and ballot bytes disables reuse. This
does not make destructive aliasing valid.

The walk attempts a second, independent allocation once, at the first
eligible warm Tiny Next. Before writing any header hash or returning to
the store, it copies the verified wire and ordered keys into that arena.
Only a successful Next can publish the complete copy. The next older
link consumes it or discards it. Reuse requires a same-set Commit whose
independently verified compact proof names the cursor round. Every local row
is read and parsed again. Exact wire and ordered key equality can save
only that row's signature verification. An equivocation that covers a
third target cannot authorize it. A Commit never seeds a subsequent link.

The walk checks that the backend returned a prefix at the requested
address and that the scratch descriptors remain stable through finish.
Overlapping hash, retained row, ballot descriptor, proof or key buffers
disable adjacent reuse. Sequential message scratch sharing is supported.

For one eligible warm Tiny phase, a successful vote verification already
establishes that its position is enabled. A local six-bit mask records each
verified position once, including unresolved votes and equivocations.
Missing positions still check the ordered keys independently. The tally
finishes this count before writing weights. Its denominator remains six.
Each phase checks voter and message buffers against the signed items, key
descriptors and key bytes. Any overlap uses the original eager count.
Cold walks and standalone tallies always count eagerly. No mask survives
a phase or changes the signature, proof or completion checks.

Each optional arena holds at most 24 records of 2 length bytes, 192 key
bytes and 2,318 wire bytes each. The 60,288-byte payload plus the
24-byte arena header on 64-bit targets is allocated off stack and
released on every exit. Both phases share each allocation.
Full and unknown profiles allocate neither copy. A failed allocation,
a short copy or an oversized wire disables that copy for the whole
batch. The other arena remains independent. A partial copy cannot
supply even the first hit.

## Deliver, evaluate and apply

1. Deliver signed RXGV1 prevotes and precommits using `@admission.vote`.
   Hold unknown headers outside the round until their transitions are
   available. During a signing window use the bounded queue instead.
2. Use `@admission.packet` on received RXGJ1 or RXGC1 evidence under
   the current trusted context. It authenticates the complete packet,
   then retains each statement. A failed write may leave an authenticated
   prefix. Refresh heads and retry the whole packet. Repeated delivery
   is idempotent. Local statements omitted by the sender remain available.
3. Re-read heads after admission. `@decision.apply` requires durable
   coverage of every position and target, or an already retained
   equivocation pair. It verifies the packet again and checks the union
   of known offenders across phases. Early commits remain deferred.
   A later complete catch-up may replace missing local steps. A local
   producer uses `@proof.build` on the safe common candidate and follows
   the same independent verification path.
4. For ordinary progression call `@decision.next`. Supply the local
   voter and the two accepted target indices as lookup hints. Both
   signed completions and the corresponding retained statements must
   match. The current and previous views are recomputed.
5. The pre-transition strict audit view must permit the candidate and
   the entire unfinalized suffix. Recompute the best head on the new
   branch, then commit heads, cursor, journal and any handoff together.
   A boundary starts the new set at round one. Reload heads after success
   and after uncertain transaction outcomes. No call modifies the
   supplied in-memory anchor.

## Recover an earlier local proof

After draining signer work, call `@delayed.apply` with one retained set
and round, fresh inputs, decision workspace and a separate packet buffer.
The helper reads both phases at that revision. It builds a proof only
for a safe, completable earlier round whose candidate strictly extends
the finalized anchor. It uses the ordinary commit path for verification,
journal replay and publication. It never requests a signature.

A result of zero means no decision, including a current or future round.
One means a commit in the same set with its cursor preserved. Two means
the old set finalized a change block and the successor starts at round
one. Reload the heads and authority after either commit. A stale set,
round zero, insufficient space or a failed operation returns `none`.
Reload before retrying an uncertain write. A no-decision result grants
no permission to sign or skip replay.

The signed fixture advances from round one on the base, reopens and
receives the fifth descendant precommit. Only the earlier-round check
moves the anchor. Separate cases recover round one at round three on
each side of a key reorder and compare the journal proofs byte for byte.

## Memory and tests

Allocate separate ballot recovery and proof buffers. For catch-up, each
proof list must also fit its local messages after the decoded descriptors.
A conservative bound per phase is n + f + 2n. Allow the largest signed
header length plus 152 bytes in the separate RXGV1 expansion buffer.
The proof verifier and round tallies may share sequential message scratch.
Use two disjoint journal buffers sized for the largest retained decision
when replaying.

Run `make storage-sqlite` then
`XLLC="$PWD/build/xllc" python3 -B verification/finality/live.py`.
Five public Tiny voters use separate SQLite databases on a structural
fork after block admission. They exchange released signed messages
in different orders with duplicates, build identical proofs and reopen
on the same handoff. Other cases cover delayed commits, early proofs,
catch-up after timeout, local-only conflicting evidence, reopened halts
and signing with overlapping identities after a key reorder.

The status fixture compares independent, warm and independent replay
on reused scratch. The adjacent Commit and Next case compares failures
and clean retries after callback mutations, destination substitution,
overlap and short mandatory buffers. Separate compiler probes check that
neither inclusion nor selective import can expose the private verifier.

Run `python3 -B verification/storage/transactions.py`
for the paired ballot fixture. It checks read and finish mutations,
failed finish, conflicting pairs, disabled and reordered keys, overlapping
and short message scratch, and zero, partial and exact copy capacity.

## Consuming finalized imports

Use `@finality.segment` in `rx-finality:segment` for the blocks covered
by a decision, including ancestors between journal entries. Start with
the accepted genesis target or resume from the last fully processed
target. Pass an immutable accepted chain, separately backed current
heads, the corresponding verified authority history, replay buffers
and disjoint index slots. Even an empty result requires a successful
journal replay and matching heads revision.

The result borrows the exact finalized anchor from the chain and the
indices from the supplied slots. It excludes the cursor and includes
each subsequent ancestor through the anchor in forward order. Read
each posterior at the returned revision and compare its full target
before consuming it. Persist a cursor by target, never by transient
index. Refresh and retry from the last completed target on a revision
change. A missing or mismatched cursor, another fork, failed replay
or insufficient capacity leaves all slots untouched.
