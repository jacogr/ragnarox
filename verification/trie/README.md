<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Raw state verification

The [v0.8.1 vectors](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
from jam-conformance/jam-test-vectors are published under
[CC0 1.0](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/LICENSE).
Keep the original files in ignored storage, including any embedded service
bytes and their attribution. The runner checks each file's SHA-256 before
parsing. It never executes embedded code or downloads data.

The [tiny trace schema](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/traces/schema.asn)
supplies 31-byte keys, opaque values and 32-byte roots. Ragnaröx uses
[Gray Paper v0.8.1](../../vendor/graypaper/text/merklization.tex) to rebuild
the commitment from these exact bytes. This checks only the raw trie.
Typed serialization, complete block decoding, state transition execution
and full configuration coverage remain outside this check.

## One tiny snapshot

From the repository root with Python 3 and Clang, fetch the unchanged
[fallback genesis](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/traces/fallback/genesis.json)
and compare its 21 entries against the supplied `state.state_root`,
`386e2cd385951170fef7f55efd68be7676884d61a6ab6e08964e9f1b0b2d94c0`.

```sh
make setup
base=https://raw.githubusercontent.com/jam-conformance/jam-test-vectors/3044cc34256adc5fad4699935d04c24a41e7e5cd
root=build/raw-state
file=traces/fallback/genesis.json
mkdir -p "$root/traces/fallback"
curl -fsSL "$base/$file" -o "$root/$file"
python3 verification/trie/verify.py "$root"
```

The generated adapter checks run separately with
`python3 -B -m unittest discover -s verification/trie`.
The focused native trie tests in `make check` need no external fixtures.

## Wider checks on master

Keep the same shell variables. Step 20 of each family supplies two
snapshots. The runner rebuilds each root and checks both commitments
again by inserting the pre-state into one pool and applying raw deletions,
replacements and insertions. An empty value still identifies a present key.

```sh
for family in fallback fuzzy fuzzy_light preimages preimages_light safrole storage storage_light
do
    mkdir -p "$root/traces/$family"
    file=traces/$family/00000020.json
    curl -fsSL "$base/$file" -o "$root/$file" || break
done
python3 verification/trie/verify.py "$root" --traces
```

### Supplemental legacy regressions

The [older algorithm](https://github.com/jam-conformance/jam-test-vectors/blob/3044cc34256adc5fad4699935d04c24a41e7e5cd/trie/merkle.py)
partitions 32-byte keys and omits the final byte in leaves. Each of the
11 cases has distinct 31-byte prefixes within that case, so partitioning
reaches singletons before the omitted byte matters. Only this fixture
adapter checks the exact 32-byte width and rejects prefix collisions
before mapping prefixes to values. It compares with the original outputs.
These cases count separately from v0.8.1 trace coverage.

```sh
mkdir -p "$root/trie"
curl -fsSL "$base/trie/trie.json" -o "$root/trie/trie.json"
python3 verification/trie/verify.py "$root" --traces --legacy
```

## All tiny raw states on master

Use a local copy of the same revision. The following retrieves a shallow
repository and extracts just the trace JSON (about 3.60 GB uncompressed)
and the optional historical file. Run `make setup` first.

```sh
root=build/trace-source
git clone --depth 1 --branch v0.8.1 --no-checkout \
    https://github.com/jam-conformance/jam-test-vectors.git "$root"
test "$(git -C "$root" rev-parse HEAD)" = 3044cc34256adc5fad4699935d04c24a41e7e5cd &&
    git -C "$root" restore --source=HEAD --worktree -- 'traces/*/*.json' trie/trie.json
python3 -B verification/trie/sweep.py "$root"
```

The runner pins one SHA-256 per family over sorted checksum lines.
Each line contains the lowercase SHA-256 of the original file, two spaces,
the repository-relative path and LF. The list includes `genesis.json`
and every eight-digit step from 1 through the family limit. Check each
manifest before parsing the family, then verify the bytes again as each
step loads. No full chain is held in memory.

For each family, compare the pre-state root and key/value map with the
previous post-state, starting at genesis. Rebuild both roots and check
both incremental endpoints for each step. The first failure stops the
run with a nonzero exit. The totals distinguish incomplete files from
successful comparisons. No steps are optional. The legacy panel runs
separately.

| Tiny family | Rebuilt roots | Continuity checks | Edit sequences | Deletes | Replacements | Inserts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| fallback | 201 | 100 | 100 | 0 | 408 | 0 |
| fuzzy | 401 | 200 | 200 | 85 | 2,726 | 416 |
| fuzzy_light | 401 | 200 | 200 | 81 | 1,624 | 243 |
| preimages | 201 | 100 | 100 | 197 | 1,001 | 418 |
| preimages_light | 201 | 100 | 100 | 26 | 764 | 183 |
| safrole | 201 | 100 | 100 | 0 | 468 | 0 |
| storage | 201 | 100 | 100 | 413 | 938 | 544 |
| storage_light | 201 | 100 | 100 | 86 | 724 | 222 |
| **Total** | **2,008** | **1,000** | **1,000** | **888** | **8,653** | **2,026** |
