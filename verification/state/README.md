<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Typed state verification

Use the [pinned trace source and retrieval instructions](../trie/README.md)
for jam-conformance/jam-test-vectors at
`3044cc34256adc5fad4699935d04c24a41e7e5cd` (CC0 1.0).
The state runner shares the raw verifier's file checks and source layout.
Keep all external data in ignored storage.

From the repository root, run `make setup` and fetch the fallback genesis
as documented there. With the default example path, run

```sh
python3 -B verification/state/roundtrip.py build/raw-state
```

On master, after extracting all eight tiny families, run

```sh
python3 -B verification/state/roundtrip.py build/trace-source --all
```

Both commands derive all sixteen keys from C(1) through C(16),
require the entries to be present
and check that the [state codecs](../../types/STATE.md) consume
each supplied value and reproduce every byte. The wider check visits all
eight genesis states and the pre-state and post-state of each of 1,000
steps. Repeated entries count once per snapshot.

The runner identifies C(255, s) by the full sparse key layout, extracts
the service index, reconstructs the key and re-encodes the account.
For possible preimages it extracts the service from the even key bytes
at offsets 0 through 6 and uses Python hashlib to derive the value hash
and candidate key. Only an exact 31-byte match identifies a preimage.
The native constructor must reproduce that key. The associated request
is located by hash and length, decoded and re-encoded with its native key.
A missing request fails the check per [accounts.tex](../../vendor/graypaper/text/accounts.tex#L100).

The runner rebuilds the trie from the combined mapping and compares the
result with the supplied root. Storage keys and requests without known
preimages pass through unchanged because the original logical inputs
are unavailable. Generated tests cover storage keys separately. Fallback
genesis has sixteen typed chapter rows, one account, two preimages, two
associated requests and no unchanged rows.
A matching root covers the combined mapping. It does not establish typed
coverage for the unchanged rows, full configuration or block execution.

The tiny verifier reserves 256 privilege rows and 256 service statistics rows.
For C(10) it reserves two assignments and 32 digests. For C(14) it
reserves twelve positions, 24 ready reports and 384 digests in total.
Exceeding these fixture capacities fails verification. The codecs take
caller-provided storage.

## History commitments

For every numbered step, the wider runner starts with the pre-state
C(3) belt. It encodes the supplied post-state C(16) outputs as 36-byte
leaves in their original order, computes the well-balanced Keccak-256
root and appends it with Keccak-256. It compares all resulting heights,
presence tags and digests against the post-state belt. It separately
checks the folded superpeak against the newest block in post-state C(3).

The runner reports nonempty logs separately. The pinned panel needs at
most eight peak slots and four outputs. These are local fixture limits.
The field codecs accept caller-supplied capacity. Exceeding capacity
fails verification. The checker uses supplied accumulation results and
does not run service code.

Run the separate generated checks with
`python3 -B -m unittest discover -s verification/state` after setup.
They exercise empty logs, reversed output order, missing peaks, altered
superpeaks and trailing data.

## Native mapping and trie integration

The runner passes the sixteen encoded values in chapter order and sorts
the remaining rows by the full key. The bridge calls `@state.map`, copies
each key to a trie entry, borrows its original bytes and calls `@trie.root`.
The host retains these bytes until the call returns. The bridge reserves
1,024 state rows, trie entries and scratch indices each. Larger snapshots
fail verification. The library takes caller-sized slices.

The generated account test uses all sixteen tiny chapters, one account,
an empty opaque value and a second opaque row. Its fixed root was computed
independently with Python hashlib using 32-byte BLAKE2b digests and the
Gray Paper leaf and branch encodings. Run it without external data with
`python3 -B -m unittest discover -s verification/state -p test_account.py`.
