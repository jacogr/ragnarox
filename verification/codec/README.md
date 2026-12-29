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
