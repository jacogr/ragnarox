<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Binary Merklization

Use exactly four ASCII bytes for each domain prefix, `node`, `leaf`
and `peak`. The dollar sign in the equations marks ASCII notation and
contributes no byte. See [notation](../vendor/graypaper/text/notation.tex#L147),
the [fixed leaf prefix](../vendor/graypaper/text/merklization.tex#L261)
and the [upstream clarification](https://github.com/gavofyork/graypaper/issues/509#issuecomment-3706909013).

[Gray Paper v0.8.1](../vendor/graypaper/text/merklization.tex) defines the
node function `N` and top-down trace `T`. Import `<rx-merkle:node>` for
`%MerkleDigest` (32 bytes) and `%HashFn`. Pass `@blake2b.256` for the default hash,
or `@keccak.256` where the protocol selects Keccak. Hash callbacks must
consume their input synchronously and write the full digest.

## Well-balanced trees

Import `<rx-merkle:balanced>` and pass a borrowed slice of byte views.
The empty root is 32 zero bytes. A single item hashes directly. Larger
trees split after the ceiling of half the item count, with odd trees
giving the left child one more item. Each internal node hashes
`"node" || left || right`. A one-item child contributes its original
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
Work space is reusable after each call, including failure. Allow four
bytes plus the sum of the two largest child widths at any split. For
fixed-width leaves of size `W`, `4 + 2 * max(W, 32)` bytes suffice.
Empty and singleton roots need no work space. A path has at most
`ceil(log2(count))` entries for nonempty input. Recursion uses at most
64 splits with unsigned 64-bit counts.

Run the [standalone consumer](../tests/merkle/balanced.xlls) after setup.

```sh
tools/native-xllc test tests/merkle/balanced.xlls -O3
```

## Constant-depth trees

Import `<rx-merkle:constant>`. Each real leaf hashes `"leaf" || item`.
The sequence is padded with zero digests to the next power of two.
Internal nodes hash `"node" || left || right` with the selected hash.
The empty tree has a zero root and no valid page. A singleton root is
the prefixed leaf hash. Use work space of at least 68 bytes or four bytes
plus the largest input size, whichever is greater.

- `@constant.root(items, hash, work, out)` and
  `@constant.leaf(item, hash, work, out)` fill one digest on success.
- `@constant.page(items, x, index, hash, work, out)` hashes the real
  items of page `index`, starting at item `index * 2^x`. It returns
  the number of digests written. The final page excludes padding.
- `@constant.within(page, count, x, index, hash, work, path)` returns
  the number of lower siblings written in top-down order beneath a
  page. Pass the global leaf index, total item count and only the real
  leaf hashes in its page. The function checks the exact page length
  and includes implicit padding. Authenticate the page separately.
- `@constant.trace(items, x, index, hash, work, path)` writes the
  top-down sibling hashes. It returns the number of levels above the
  page, `max(0, ceil(log2(count)) - x)`. With `x = 0` this is a single
  item's proof. A page covering the entire tree has an empty proof.
- `@constant.verify(page, count, x, index, path, hash, work, root)`
  expects the exact slice of real leaf hashes and the exact trace,
  plus the trusted item count, page coordinates and root. Compare the
  relevant leaf with `@constant.leaf` to authenticate a specific item.
  The verifier checks page length, inserts the required padding and
  rebuilds the root. Counts above 2^63 are rejected.

All output slices hold caller-owned digests. Insufficient capacity or
invalid page indices return none. Discard partial page and trace data
on failure. A false verification result includes insufficient work space.

## Mountain ranges and belts

Import `<rx-merkle:mmr>`. A `%Peak` carries a presence bit and a digest.
Supply the live prefix in ascending height order. A present zero hash is
distinct from an empty slot. The digest of an empty slot is ignored.

- `@mmr.append(slots, len, leaf, hash)` borrows the full capacity and
  updates the live length by reference. Start with length zero. Each
  occupied height combines the **older** peak on the left with the new
  carry on the right, hashing the 64 bytes directly. A gap stops the
  carry. An invalid length or a full carry with no available slot returns
  false before changing the range. One extra slot always suffices.
- `@mmr.superpeak(peaks, out)` takes just the live prefix. No peaks yield
  zero and one present peak yields its digest. Every later present peak
  updates the result to Keccak-256 of `"peak" || result || peak`,
  regardless of the append hash.
- `@mmr.encode(peaks, writer)` in `<rx-merkle:encoding>` uses the
  additional import `-I rx-codecs=codecs`. It writes the natural count
  of slots and then each optional digest as byte zero for an absent
  slot or byte one followed by 32 bytes. Keep the writer separate from
  peak storage. Short output leaves bytes and cursor unchanged.

The [recent-history example](../tests/merkle/mmr.xlls) follows
[the accumulation output log](../vendor/graypaper/text/recent_history.tex).
It encodes each service index as four little-endian bytes followed by
its 32-byte output, preserves sequence order and appends the well-balanced
root for each block. Both the tree and the append operation use Keccak.
