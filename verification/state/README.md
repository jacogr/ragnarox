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

Both commands derive C(1), C(2) and C(3) keys, require the entries to be present
and check that the [authorization and history codecs](../../types/STATE.md) consume
each supplied value and reproduce every byte. The wider check visits all
eight genesis states and the pre-state and post-state of each of 1,000
steps. Repeated entries count once per snapshot. This covers these three
tiny state chapters only. Full configuration, other chapters and block
execution remain outside the check.
