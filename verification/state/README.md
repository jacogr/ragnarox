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

Both commands derive C(1), C(2), C(3) and C(16) keys, require the entries to be present
and check that the [state codecs](../../types/STATE.md) consume
each supplied value and reproduce every byte. The wider check visits all
eight genesis states and the pre-state and post-state of each of 1,000
steps. Repeated entries count once per snapshot. This covers these four
tiny state chapters only. Full configuration, other chapters and block
execution remain outside the check.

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
