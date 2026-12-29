<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline JAM codec checks

Use a local checkout of [jam-conformance/jam-test-vectors at 3044cc3](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
(CC0-1.0, JAM v0.8.1). Keep the vectors outside the source tree or under
`build/`. Run on master with the repository toolchain after setup.

```sh
python3 -B verification/codec/examples.py /path/to/jam-test-vectors
```

The runner authenticates each input by SHA-256, compiles a temporary native
adapter under `build/` and checks exact consumption, length and byte identity.
No network access or external data is needed during normal tests.

For each of tiny and full, expect 15 standalone binaries from `codec/`
and one checked report from `stf/reports/*/many_dependencies-1.bin`.
The latter uses bytes [1, 792) of the first guarantee and checks the next
four bytes against its JSON slot. Independent JSON comparisons cover the
single lookup count, the ordered pairs, the result count and first service
ID at both empty and four-entry lookup boundaries. The signed header
examples also check that the unsigned encoding ends exactly before the seal.

The standalone report has inconsistent export totals. Both standalone
dispute examples have descending verdict targets. The adapter requires
these structural encodings to round-trip and their separate semantic checks
to reject them. See the [wire contracts](../../types/README.md).
The adapter sizes its caller storage for the pinned examples and tiny traces.
It does not check signatures or execute blocks or services.

## Tiny trace families

Run the offline host tests and the full trace sweep separately.

```sh
python3 -B verification/codec/test_traces.py
python3 -B verification/codec/traces.py /path/to/jam-test-vectors
```

Supply both JSON and binary files for each of the eight tiny families.
The runner reuses the [state verifier](../trie/sweep.py) JSON manifests.
It separately pins the SHA-256 of checksum lines sorted by path for every binary
family, including genesis. Each line contains a lowercase SHA-256 digest,
two spaces, the relative path and a newline.

The runner independently encodes the supplied raw states in JSON key
order. It compares those bytes with the complete binary prefix and suffix
before passing the exact middle to the block decoder. Genesis contains
a signed header followed by one state. Each later step contains a
pre-state, a block and a post-state.

Expect eight genesis headers and 1,000 blocks. Each family starts a fresh
chain. The runner checks the signed header extent against JSON field
lengths and the original seal. It compares the native digest with Python
BLAKE2b-256 over the original signed bytes, including the seal, following
[the parent definition](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/header.tex#L15).
Each successor supplies the expected digest of its predecessor. The last
header of each family has no successor in the corpus.

The runner counts exact block round trips, parent comparisons, header
prior roots against supplied pre-state roots and state continuity against
the preceding post-state root. Each failed link counts as a gap and fails
the command. A bad pin, invalid frame, digest mismatch or failed round trip
stops verification immediately. This corpus supplies no full-profile traces.
Root reconstruction and history checks are separate.

## Tiny and full state components

Use the same pinned checkout for the [authorization](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/authorizations/authorizations.asn)
and [history](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/history/history.asn)
STF examples.

```sh
python3 -B verification/codec/test_components.py
python3 -B verification/codec/components.py /path/to/jam-test-vectors
```

Each profile has five authorization and four history cases. The adapter
authenticates both original files per case with a separate path-sorted
checksum manifest per family and profile, using the trace manifest format.
It independently encodes the JSON input prefix and both states, checks
the NULL output and exact end of file, then passes **original binary spans**
to the [state codecs](../../types/STATE.md). The projected authorization
input is specific to the fixture and serves only to locate the first state.

The [Gray Paper state mapping](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/merklization.tex#L22-L30)
gives the following comparisons per profile, including both pre- and post-state.

| Component | Exact round trips | Wire form |
| --- | ---: | --- |
| C(1) | 10 | One counted authorizer pool per core |
| C(2) | 10 | Eighty hashes per core without count prefixes |
| C(3) | 8 | Counted history followed by counted optional peaks |

Tiny has two cores and full has 341. Each history record contains the
header hash, accumulation superpeak (`beefy_root`), state root, four-byte
little-endian slot and counted hash pairs, in that order. The
[shared schema](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/lib/jam-types.asn#L431-L462)
calls the first hash in each pair `WorkReportHash`. The Gray Paper describes
a work-package hash. This check preserves the supplied 32 bytes and their
order. It establishes serialization only. It does not derive package identities,
evaluate a transition or reconstruct a full state root.
