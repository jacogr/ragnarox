<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# State trie

[Gray Paper v0.8.1](../vendor/graypaper/text/merklization.tex) defines the
state commitment over serialized key and value pairs. Import through
`-I rx-trie=trie` with `-I rx-hash=lib/hash`, xllc-lib and LLVM bindings.
The trie does not interpret the state schema.

## Node encoding

`<rx-trie:node>` defines `%Key` (31 bytes), `%Identity` (32 bytes) and
`%Node` (64 bytes). Each operation borrows inputs for the duration of
the call. Supply a separate writable destination.

- `@trie.branch(left, right, out)` clears the high bit of the left
  identity and appends the full right identity. As specified in
  [notation.tex](../vendor/graypaper/text/notation.tex), bit order is
  most significant first within each byte.
- `@trie.leaf(key, value, out)` writes a tag, the full key and a 32-byte
  payload. Values up to 32 bytes use tag `0x80 | length` and zero padding.
  Longer values use tag `0xc0` and their Blake2b-256 digest.
- `@trie.identity(node, out)` hashes all 64 bytes with Blake2b-256.
  An empty subtree has a zero identity and no node encoding.

## Rebuilding a root

`<rx-trie:root>` defines `%Entry` as a key and a borrowed `%Bytes` value.
`@trie.root(entries, order, out)` accepts unordered entries and needs
one writable 64-bit index per entry. Keep these scratch indices, input
storage and destination disjoint. Only indices move during partitioning.
Duplicate keys fail even when both values agree. Failure leaves the
destination unchanged and may modify the scratch indices.

The traversal partitions on key bits from 0 to 247. A single item ends
the path immediately. A shared prefix contributes one branch per bit
with zero for each missing child. Stack depth is bounded by the key width.

Run the [node](../tests/trie/node.xlls) and [root](../tests/trie/root.xlls)
consumers from the repository root after setup.

```sh
tools/native-xllc test tests/trie -O3 \
  -I rx-trie=trie -I rx-hash=lib/hash \
  -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm
```

## Incremental commitments

`<rx-trie:update>` maintains a root in caller-owned `%Slot` storage.
Initialize a single live `%Trie` with `@trie.init(pool)`. Keep the pool
exclusive for its lifetime. Copying the handle does not copy the slots.
Treat fields of the trie and slots as implementation details.

- `@trie.insert(t, key, value)` requires an absent key.
- `@trie.replace(t, key, value)` requires a present key and allocates no slots.
- `@trie.delete(t, key)` requires a present key and recycles discarded slots.
- `@trie.commitment(t, out)` copies the cached root to separate storage.

The pool holds one slot per nonempty leaf or branch. Inserting into an
empty child needs one slot. Splitting a leaf adds one leaf, one branch
at the first differing bit and one branch per preceding shared bit
below the insertion point. Two keys differing only in the last bit
therefore need 250 slots in total. Invalid operations and insufficient
capacity return false before modifying storage.

The trie copies leaf keys and retains node identities. It borrows value
bytes only during insertion or replacement. Keep inputs outside the pool.
Retain values separately if later retrieval or persistence is needed.

See [raw state verification](../verification/trie/README.md) to compare
rebuilds and incremental edits with independently supplied roots.
