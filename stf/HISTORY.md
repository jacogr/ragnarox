<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Recent History

Import `<rx-stf:history>` with `-I rx-stf=stf` and the types, codecs,
hash, Merkle and upstream library roots. The two stages follow
[Recent History](../vendor/graypaper/text/recent_history.tex).
Start with a valid [C(3) history](../types/STATE.md).

1. Call `@history.correct(prior, parent, slots)` before accumulation.
   Pass the prior state root from the new header and one writable
   `%RecentBlock` per old record. The result shares the old belt and
   copies the block descriptors, replacing only the newest state view.
   An empty history stays empty. Both profiles retain up to eight records.
2. Call `@history.finish(config, corrected, header, slot, packages, root,
   store)` with the signed header hash, time slot, canonical package pairs
   (32-byte package hash followed by 32-byte segment root, strictly
   increasing keys), and a computed accumulation-output digest. The new
   record contains the updated belt's superpeak and a zero placeholder
   for the next correction. Only a full history loses its oldest record.

Supply a stable `%HistoryStore` with room for the retained records and
the new record, and enough peak slots for the prior belt plus one if
every height is occupied. The result borrows both slices, two digests
inside the store, the supplied header hash and pairs, and the retained
hash and package bytes including the parent root. Keep all referenced
storage live and unchanged. Use disjoint input, correction and final
storage. Treat shared views as read-only. On failure discard the
destination buffers. Neither operation modifies the source history.

Run the standalone checks from the repository root after setup, repeating
with `-O3` for the optimized build.

```sh
tools/native-xllc test tests/stf -I rx-stf=stf -I rx-types=types -I rx-codecs=codecs -I rx-hash=lib/hash -I rx-merkle=merkle \
  -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm \
  -I vendor/xllc-bindings/bindings/libc -O0
```

## Signed block inputs

After correction using `header.unsigned.state`, call
`@history.apply(config, corrected, header, guarantees, outputs, work, store)`.
Use the same header and the decoded guarantee sequence from the block.
Block validity and accumulation execution are upstream responsibilities.

The transition hashes the full encoded header including its seal with
BLAKE2b-256. It sorts guarantee indices by unsigned package hash and
pairs each key with its segment root. Duplicate keys fail. The original
guarantee order is preserved. `@history.outputs(outputs, buffer, leaves,
root)` uses the balanced Keccak tree over 36-byte leaves in supplied
order. Each starts with the four-byte little-endian service index. An
empty output list has a zero root. The result feeds `@history.finish`.

Provide disjoint storage for `%HistoryWork` and its slices.

- `buffer` holds the larger of the encoded signed header and 36 bytes
  per output. `leaves` needs one byte view per output.
- `order` needs one 64-bit index per guarantee. `pairs` needs 64 bytes
  per guarantee.
- The new record borrows `work.identity` and the populated `pairs`
  prefix. Keep both live and unchanged alongside the storage described
  above. Other work buffers can be reused after the call.

Discard work and destination contents on failure. The transition does
not change input descriptors or their bytes.

## Offline transition checks

Follow the [codec fixture instructions](../verification/codec/README.md)
for jam-conformance/jam-test-vectors at
`3044cc34256adc5fad4699935d04c24a41e7e5cd` (CC0-1.0, JAM v0.8.1).
Run the generated adapter tests without external data. Run the isolated
sweep separately on master with a local checkout of the pinned fixtures.

```sh
python3 -B verification/stf/test_history.py
python3 -B verification/stf/history.py /path/to/jam-test-vectors
```

The runner authenticates the original binary and JSON files using the
codec manifests. The four isolated cases per profile start with zero,
one, seven and eight records. They supply a header hash, parent state
root, accumulation root, slot and ordered dictionary. The native adapter
uses those input bytes and the prior history to compute C(3). The
supplied posterior bytes enter only the host comparison.

For joint tiny replay, `history.transition(lib, prior, block, outputs)`
takes C(3), the complete signed block and supplied C(16). It returns the
computed C(3), eviction flag, nonempty output flag and number of package
pairs. The fixture adapter reserves eight prior peak heights, nine result
heights, four outputs, two guarantees, 32 work digests, 256 preimages,
six assurances and sixteen verdicts. Excess input fails the check. These
are adapter capacities. No full-profile traces are available. The checks
do not validate signatures or execute accumulation.
