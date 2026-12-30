<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline auditing

Use `<rx-audit:candidates>` for [audit selection](../vendor/graypaper/text/auditing.tex).
Give each accepted block independent storage, including competing blocks at the same slot.
See [report evaluation](EVALUATION.md) for historical state, retry and judgment inputs.

Call `@audit.candidates(cfg, validators, prior, available, slots, scratch)` with
the **prior** active validator count, all configured prior C(10) assignments
and the exact ascending `available` output from `@assurances.resolve`. The
caller establishes completeness and block acceptance. Matching uses the
BLAKE2b-256 hash of each canonical report. Neither post-transition
assignments nor the new epoch size determine the selection.

Reserve one `%Candidate` per active core and a disjoint disposable byte
slice large enough for the largest report. A failed call can change both
buffers. A successful result borrows only the slots. Read a hash only when
`present` is set. Keep the report data separately for replay.

`@audit.draw(q, seed)` is the pure [shuffle](../vendor/graypaper/text/utilities.tex)
step for a verified initial audit VRF output. It does not authenticate
the seed. It takes the first ten draws (or all cores if fewer), then
discards holes. Only the first `count` core indices in the result are live.
The order is draw order, before announcement set encoding.

Run `tools/native-xllc test tests/audit/candidates.xlls -O0` and repeat
at `-O3`. Independent Python checks used `hashlib.blake2b` with a 32-byte
digest over a zero seed and four-byte little-endian group counter. Each
little-endian word selects a position modulo the remaining pool size.
Replace that position with the tail and pop the tail.

## Accepted headers and initial duties

Use `@audit.open(cfg, input, space)` once per accepted block. The caller
must supply a consistent accepted transition. This function checks the
seal and entropy proofs with [Safrole's verifier](../stf/seal.xlls).
It does not perform block admission or derive the schedule. Supply

- the signed header, posterior active validators, posterior η₃ and the
  selected schedule entry (32-byte fallback key or 33-byte winning ticket)
- prior validator records, prior assignments and the complete accepted
  list of newly available reports as described above
- separate `%AuditSpace` header storage, report scratch and candidate slots.

The resulting `%AuditBlock` owns the signed header hash and entropy output.
Keep prior validator descriptors, key bytes and candidate slots alive and
immutable for all duties. Reuse the header and report scratch immediately.
Use only successful results, with separate live storage for each fork.
A proof of selection binds the entropy output. Two headers may share that
output. Signed announcements also bind the full signed header hash.

Call `@audit.challenge(block, validator, data)` with a 41-byte buffer and
pass the returned registered public key, context and empty auxiliary
message to an external Thin prover. Keep the buffer live for the request.
Pass the 96-byte answer to `@audit.initial(block, validator, proof)` even for
your own proofs. An absent result indicates failure. A present result
with count zero is a verified empty selection.

### Linked checks

After [Bandersnatch setup](../lib/crypto/bandersnatch/README.md), run

```sh
python3 -B verification/audit/check.py
python3 -B verification/stf/safrolecheck.py build/conformance
```

The latter requires the pinned JAM vector tree at the supplied path.
[fixture.py](../verification/audit/fixture.py) exposes `fixture(n)` for
6 and 1023 validators. Its dictionary contains concatenated Bandersnatch
`keys`, signed `header`, verified `entropy`, `seal_context` and concatenated
initial `proofs` for indices zero through five. A separate Rust program
generates and verifies Thin proofs with locked ark-vrf and public test
seeds. It never uses node secrets. For position i below six repeat byte
i + 1 32 times. Otherwise repeat LE32(i + 1) eight times.

Slot six uses a zero fallback seed, parent byte 0x55 repeated 32 times,
zero state commitment and no markers or offenders. The extrinsic hashes
are supplied by the independent guarantee fixture for assurances of
core one by the first 5 or 683 validators. These are signed component
fixtures. The linked test supplies a separate minimal accepted report
view and exercises a prior-set resize independently of block admission.

## Announcing duties

Supply JAM seconds to `@audit.tranche(slot, now)`. Slots start every six
seconds and tranches are eight seconds from that block's slot start.
A timestamp before the slot has no current tranche. The result remains
wide even though serialization supports only 0 through 255. In
[notation.tex](../vendor/graypaper/text/notation.tex), append adds one
element to a sequence. No larger octet encoding is specified. Reject
larger indices without wrapping or invalidating earlier commitments.

1. Give the verified block, clock, validator and proof to `@announce.first`.
   It derives the initial set, including when that set is empty.
2. Use `@announce.message` and a disposable `%AnnouncementBuffer` to
   obtain the exact registered key and message for the external signer.
   The message borrows the buffer. Set members are byte strings, so
   LE16(256) precedes LE16(1). The fixed-width members have no count prefix
   under [set serialization](../vendor/graypaper/text/serialization.tex).
3. Pass every returned or received signature with its proof to
   `@announce.initial`. It reconstructs the complete signed statement.
   The low-level `@announce.signed` authenticates bytes alone and cannot
   authorize an announcement without selection evidence. Keep the
   signature and proof with the returned claim for forwarding.

Run `tools/native-xllc test tests/audit/announce.xlls -O0` and repeat at
`-O3`. The linked check above also uses Node.js for independent signatures
over the expected initial set and intentionally incorrect sets.

## Tracking signed evidence and later duties

Use `@observations.start(block, claims, votes)` in
[view.xlls](view.xlls) once per accepted block. The
caller owns disjoint mutable arrays. Reserve one announcement slot per
observed (tranche, validator) pair and one vote per (core, validator,
sign). Do not modify the view or its backing data outside these calls.
Keep all accepted vote signatures live and immutable. Retain the original
signed announcements and their proofs separately for forwarding. A merged
set is a local index and cannot be forwarded as a signed statement.
An admission failure, including lack of storage, leaves counts and
membership unchanged. Retry after supplying any missing witness data.
There is no negative judgment on admission failure.

- `@observations.initial` authenticates and records a proven announcement
  for tranche zero. `@observations.vote` verifies a signed judgment under
  the prior key and report identity. Duplicate statements consume no extra
  slots. Opposite votes from one validator remain distinct evidence.
- At each later eight-second boundary and whenever evidence changes, call
  `@observations.triggers(view, validator, core, tranche)` for every live
  core. A known negative makes the duty mandatory under the prose before
  eq:announcement, even though eq:latertranches only shows the random
  route. No additional VRF is required in that case. Existing commitments
  must be completed regardless of subsequent changes.
- For the random route, use `@audit.later` with 74 bytes of context
  storage. It returns the external prover request. Pass its response
  to `@audit.draw.later` with the current number of distinct prior
  announcements without a positive judgment. A present false means
  the proof verified but the draw missed. The exact test is
  `validatorCount * LE16(output) < 131072 * missing`.
- Supply one `%AuditReason` per selected core. For a mandatory duty use
  empty witnesses and an empty proof. For a random duty provide the
  proof and distinct indices of all current prior no-shows for that
  report. Use `@observations.propose` and `@announce.message` for the
  external signer. Multiple additions to a tranche are allowed.
  Supply zero reasons to sign an empty set. A verified empty statement
  establishes only that validator's statement. It cannot revoke prior
  commitments or establish readiness of the whole tranche.
- For local and remote signed statements use `@observations.later`.
  Authenticate the referenced announcements first, starting at tranche
  zero, and any negative judgment used as evidence. Bound each observation
  to the corresponding block view. An Ed25519 judgment by itself signs
  only the report hash under its validity domain.

The Gray Paper leaves observation timing open. Our policy cannot prove
that a sender had not yet seen a particular vote. For a received statement
we require the referenced distinct signed witnesses to exist for that
report and the preceding tranche. We still admit the statement when our
view already contains later positives. For a new local proposal we require
the current exact missing set. Keep earlier published duties when a
no-show is resolved. When new no-shows appear, reuse the report-specific
proof to reevaluate the threshold and announce any new duties.

Run `python3 -B verification/audit/evidence.py` for signed mixed evidence,
duplicate and late messages, conflicts and individual mutations.

## Block decisions

Use [status.xlls](status.xlls) with an authenticated view and a local
`%Perspective`. Supply the signed header hash, current JAM seconds,
prior validator index and actual accumulated core flags for the chain
under consideration. Only mark an accumulation if the exact report was
accumulated. The core number alone is insufficient.

[Auditing](../vendor/graypaper/text/auditing.tex) leaves the definition
of A_n incomplete. Supply one `%ReadyTranche` in strictly increasing order
for each tranche whose observation window and local duty calculation you
consider complete, including your own duties before publication. Omit
unknown tranches. The caller must reevaluate readiness and local duties
when evidence changes. The model never infers an empty tranche from
silence. It unions local obligations with the signed duties for each
ready tranche.

`@audit.report` counts both signs, overlapping voters and mandatory
escalation. `audited` is the Gray Paper result. More than two thirds
positive suffices. Otherwise there must be no negative and every known
duty in at least one ready tranche must have a positive judgment. An
explicitly established empty set satisfies that subset test. The
optional `witnessed` policy additionally requires at least one duty on
this route. The strict quorum route needs no readiness row.

`@audit.status` combines all available reports. An accepted block with
none is immediately audited. Use `audited` as the audit prerequisite for
finalization. Neither voting nor chain selection occurs here. The
independent `disregard` signal follows the final paragraph of Auditing, which requires
at least one third negative on a report accumulated by that chain. The
overview instead says greater than one third. This implementation uses
the explicit inclusive rule for accumulation only.

Run `tools/native-xllc test tests/audit/status.xlls -O0`, repeat at
`-O3` and rerun `python3 -B verification/audit/evidence.py` to check
late changes to a previously ready tranche and the accumulation boundary.

## Finding a verdict quorum

[quorum.xlls](quorum.xlls) handles one live report at a time. Supply the
prior validator epoch from the report's availability history. The
header slot alone cannot identify the voting epoch across a transition.
The given epoch must match the current or previous set in the prospective
block's `%Judges` by Ed25519 key at every index. Supply the accepted
prior C(5) and an immutable authenticated observations view.

`@quorum.select` scans every vote before choosing a quorum. It retains
both signatures of a conflicting voter for evidence and excludes that
index from verdict selection. Repeated same-sign records in a fabricated
index are invalid. Real duplicates are removed on admission.

For V = 3c validators a verdict contains 2c + 1 votes. Select the lowest
indices that collectively satisfy an admissible composition. Try all
positive, then all negative, then c positive and c + 1 negative. Emit
in ascending validator index order. The selected verdict borrows its
target and caller-owned `%QuorumSpace`. An absent result indicates invalid
inputs. For recorded or pending targets ignore the verdict storage.
This selection is provisional until the [Disputes](../stf/DISPUTES.md)
evidence and signature checks pass.

Run `tools/native-xllc test tests/audit/quorum.xlls -O0` and repeat at
`-O3` to check exact quotas, excess votes, conflicts and epoch bounds.

## Producing a judgment

Use [judgment.xlls](judgment.xlls) with an admitted block view and the
evaluation for that exact report. The evaluation must be conclusive and
bound to this header and candidate. An unavailable bundle, insufficient
workspace or any other indeterminate result produces no signing request.

`@judgment.request(view, result, core, validator, data)` returns a
registered key and a message borrowing 43 bytes of caller storage. Sign
only the returned length. The ASCII domain is `jam_valid` or
`jam_invalid`, followed by the report hash. Keep the evaluated material
and statement live through signing. Pass the signature back through
`@judgment.accept` for verification and admission. Alternatively use
`@judgment.sign` with a synchronous external callback and a fresh 64-byte
signature buffer per vote. Keep all recorded signatures live and
unchanged for the lifetime of the view.

The local path checks only the supplied view. It refuses a known opposite
vote and allows same-sign retries. Before submitting a request to an
external signer, the caller must serialize and durably reserve the decision
by registered Ed25519 public key and report digest. This identity spans
all forks, epochs and tranches, even when a validator changes index. An
in-flight request or a restart must preserve the reservation. Refuse an
opposite decision or an unavailable reservation store. A failed or delayed
response does not establish that the signer never signed. With
`@judgment.sign`, reserve before calling it or inside the adapter before
forwarding the request to the signer.

Identify local obligations before requesting evaluation. Unsolicited
peer votes go through `@observations.vote` and preserve both sides of any
conflict. A signature binds the report independently of observation time.
Only a successful local return may be published. Network publication
and key custody are external.

Run `tools/native-xllc test tests/audit/judgment.xlls -O0` and repeat at
`-O3` for signed responses, retries, conflicts and refusal cases.

## Dispute handoff

Call `@audit.dispute` in [dispute.xlls](dispute.xlls) with the same history
as quorum selection and separate caller-owned `%DisputeSpace`. Supply the
original accepted guarantee and the signing rotation's validator sequence
in `%GuaranteeHistory`. Use a zero count when no culprit evidence is
available. Provide enough report scratch for its canonical encoding. The
guarantee and credential eligibility come from Reports admission.

A failed call indicates inconsistent evidence or insufficient storage.
Discard workspace on failure. When `ready` is clear, `recorded` separates
existing classifications with no new evidence from pending cases.
A fresh good verdict needs an eligible negative fault. A bad verdict
can proceed without culprits. Wonky has neither fault nor culprit records.
A recorded good or bad target can still produce evidence without another
verdict. Eligible dissent includes conflicting statements where applicable.

The result includes one verified `%Disputes` candidate and the corresponding
offender marker. Each list has distinct Ed25519 keys in ascending byte
order, excluding prior offenders. Keep at most the first sixteen fault
keys. Previously omitted keys can be supplied again after admission.
A key in both lists occurs twice in the header marker. Keep all source
views and storage live and disjoint. The caller chooses an eligible chain,
including avoiding a chain that already accumulated a nonpositive target.

`@disputes.verify` authenticates each ready candidate before return.
Apply it to the same prior state with `@disputes.apply` to validate the
marker and update C(5) and assignments. Run
`python3 -B verification/audit/disputes.py` for Tiny signed cases at
both levels including marker ordering, prior offenders, supplementary
evidence, altered signatures and assignment removal.
