<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Signed block transitions

The chapter numbers follow Gray Paper v0.8.1
[State Merklization](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/merklization.tex).
The archive implements the retained portion of `eq:ancestors` over
signed headers from `eq:header` in
[The Header](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/header.tex).

## Reading prior state

[The prior reader](prior.xlls) projects a trusted, complete keyed state
into the typed inputs to one transition. Use `@prior.read(cfg, chapters,
extra, space)` with the exact sixteen C(1) through C(16) value slices in
order and a separate unique map of all other 31-byte keys. Retain the
original bytes, extra records and workspace unchanged. The reader checks
the entire encoding of every chapter, including C(16) even though each
block replaces the log. It checks every C(255,s) account and builds a
numeric service index for Reports. Other records stay opaque until the
corresponding operation needs them. Authenticate the prior root separately.

Provide disjoint `%PriorSpace` slices for the decoded records.

* Supply one pool, assignment and core activity row per core, up to eight
  history records and the prior MMR peak slots.
* Supply pending, staging, active and previous validators separately,
  the accumulated tickets and both validator activity arrays. C(8) and
  the current validator activity sequence must have the same count.
* Supply the prior privilege dictionary, service activity and output log,
  a service index slot per account, one ready row and history set per
  epoch slot, and backing for the queued reports. Keep assignment and
  ready digest arrays separate, with up to 16 digests per report.

Malformed records and insufficient storage return `none`. Treat all
workspace as disposable on failure. The [state codecs](../types/README.md)
and [service account contract](ACCOUNTS.md) describe the wire types.

## Ancestry

[The link checker](ancestry.xlls) walks a nonempty archive of exact signed
header bytes, newest first. `@transition.links(config, head, before,
archive, slots)` takes the current header, prior C(11) slot and one
writable ancestor slot per retained header. The newest ancestor's slot
must match C(11). Each child authenticates its parent's complete header
hash, provides the state root after that parent and must advance time.
This preserves parent evidence across skipped slots. Every link borrows
the original child bytes. Retain these and the descriptor array through
the [Reports](REPORTS.md) checks. A broken or incomplete edge, missing
parent or short output array returns `none`. The caller retains only
previously accepted ancestors on the selected chain.

Run the [chapter tests](../tests/stf/prior.xlls) and
[edge tests](../tests/stf/ancestry.xlls) at both optimization levels.

```sh
tools/native-xllc test tests/stf/prior.xlls -O0
tools/native-xllc test tests/stf/ancestry.xlls -O0
tools/native-xllc test tests/stf/prior.xlls -O3
tools/native-xllc test tests/stf/ancestry.xlls -O3
```

## Deriving a block

Use the same profile at every stage and link the native
[Safrole verifier](SAFROLE.md). [The transition](transition.xlls) exposes
`@transition.apply(cfg, prior, wire, parent, root, ceiling, archive, space)`.
Pass the prior reader result, original signed block, accepted parent
header hash, computed prior root, inclusive slot ceiling and authenticated
header archive. Retain at least the immediate parent and every ancestor
needed for a lookup. The horizon is 24 slots on Tiny and 14,400 on Full.

1. Check parent, prior root, time and the extrinsic commitment. Correct
   the prior recent history with the parent state root and bind the archive.
2. Apply Disputes using the prior validator sets. Supply the resulting
   offenders to Safrole and Reports. Verify markers, seal and VRF proofs.
3. Authenticate Assurances against prior active keys and resolve the
   judged assignments. Admit Reports with the new epoch and the resulting
   vacancies. Context checks use the original assignments.
4. Execute [Accumulation](ACCUMULATION.md) with the newly available
   reports and current entropy. Derive the remaining account records,
   queues, output log, authorization pools, history and statistics.

Provide separate writable `%TransitionSpace` slices for the block fields,
corrected history, ancestor links, judged assignments, encoded dispute
sets, assurances, reports, service journal and finalization. Size shared
temporary bytes for the largest of the admission preimages, dispute
report serialization and Reports credentials. Include the embedded
Safrole workspace. Keep this object at a stable address, with the original
inputs and all referenced storage live through serialization. Failure may
consume scratch. A local host error aborts the transition.

## Publishing a complete map

After success call [`@transition.map(cfg, result, buffer, scratch, slots)`](publish.xlls).
Provide one buffer for the encoded chapters, separate staging bytes
for the largest chapter, and one destination slot per live service
record plus sixteen. C(7) already includes its validator count and
borrows the selected staging bytes. Other encoded chapters borrow the
buffer. Service records borrow the retained execution results and prior
state. The returned array contains the sixteen positional entries then
the ordered service records. A short buffer, malformed chapter or invalid
service index returns `none`. Discard scratch on any failure.

Rebuild the trie from the complete array. Publish state and advance
the header archive together only after the root succeeds. Copy borrowed
bytes before releasing or reusing their backing.
