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
