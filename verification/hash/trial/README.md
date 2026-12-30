<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# BLAKE2b-256 compression trial

Use the repository toolchain, Python 3.11+, stable Rust and the system
`size` command. Run from the repository root.

```sh
make setup
python3 -B verification/hash/trial/test_trial.py
python3 -B verification/hash/trial/run.py --check
python3 -B verification/hash/trial/run.py
```

The manual `blake2b-trial.yml` workflow runs on master only. Remove that
workflow and this directory to retire the experiment. No production module
or standard benchmark imports this trial.

- **Current** imports the unchanged scalar implementation.
- **Fixed** expands the same twelve rounds with constant word indices.
- **Lanes** computes four independent G functions in parallel within one
  message. B stays in place as A, C and D shift for diagonal mixing.
  Complementary shifts express each constant rotation.

Both generated candidates force compression inlining, so comparisons with
current include that policy change. The input loop, initialization, tail
and digest output come from the pinned production source. Source drift
stops generation. Standalone O3 object text sizes include the common
bridge and helpers for each arm and exclude constant data. They describe
individual builds.

The [standard benchmark](../README.md) supplies the wrapper, inventory,
call counts, orders and sample checks. All three arms must reproduce every
32-byte hashlib answer at O0 and O3 before timing. The O3 process times
complete single-message hashes on the same buffers after one warmup per
arm. It uses all six orders then their reverse. Linux runs inherit one
verified logical CPU. Darwin development runs are unpinned.

Find raw elapsed nanoseconds, host and compiler details, source digests,
sizes and a Markdown table under `build/verification/hash/trial/`. Each
ratio is the median of twelve within-round ratios. Values above one mean
the denominator was faster. Keep offsets and sizes separate.
