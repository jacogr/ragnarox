<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Binary Merklization

[Gray Paper v0.8.1](../vendor/graypaper/text/merklization.tex) defines the
node function `N` and top-down trace `T`. Import `<rx-merkle:node>` for
`%Digest` (32 bytes) and `%HashFn`. Pass `@blake2b.256` for the default hash,
or `@keccak.256` where the protocol selects Keccak. Hash callbacks must
consume their input synchronously and write the full digest.

## Well-balanced trees

Import `<rx-merkle:balanced>` and pass a borrowed slice of byte views.
The empty root is 32 zero bytes. A single item hashes directly. Larger
trees split after the ceiling of half the item count, with odd trees
giving the left child one more item. Each internal node hashes
`"$node" || left || right`. A one-item child contributes its original
bytes. There are no length fields. Use the protocol's expected item
width or an unambiguous encoding, since different divisions of the same
bytes can otherwise give the same input to the hash.

- `@balanced.root(items, hash, work, out)` returns true on success and
  leaves the caller's digest unchanged on failure.
- `@balanced.trace(items, index, hash, work, path, digests)` returns an
  optional count. Supply one byte-view slot and one digest slot per level.
  The first count views give siblings from the root down. Keep both the
  original leaf storage and digest slots live and unchanged while using
  the trace. An invalid index or insufficient storage returns none.
  Discard partial path and digest contents on failure.
- `@balanced.verify(leaf, index, count, path, hash, work, root)` takes the
  exact trace slice and a trusted root, index and item count. It rejects
  missing or extra levels, invalid indices, internal siblings of the wrong
  size, insufficient work space and mismatched roots.

All writable buffers must be disjoint from one another and the inputs.
Work space is reusable after each call, including failure. Allow five
bytes plus the sum of the two largest child widths at any split. For
fixed-width leaves of size `W`, `5 + 2 * max(W, 32)` bytes suffice.
Empty and singleton roots need no work space. A path has at most
`ceil(log2(count))` entries for nonempty input. Recursion uses at most
64 splits with unsigned 64-bit counts.

Run the [standalone consumer](../tests/merkle/balanced.xlls) after setup.

```sh
tools/native-xllc test tests/merkle/balanced.xlls -O3 \
  -I rx-merkle=merkle -I rx-hash=lib/hash \
  -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm
```
