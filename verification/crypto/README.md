<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline Ed25519 verification

Ragnaröx imports `@ed25519.verify` from `<lib:crypto/ed25519>`.
Pass the public key, domain-prefixed message and signature in that order.
The [upstream verifier](../../vendor/xllc-lib/lib/crypto/ed25519.xlls)
checks the original encodings and canonical signature scalar with JAM's
cofactored ZIP 215 equation. Linux ARM64 uses a scalar projective loop.
Darwin ARM64 and x86-64 use packed arithmetic. See the [upstream notes
and license notices](../../vendor/xllc-lib/lib/crypto/README.md), including
[dalek](../../vendor/xllc-lib/lib/crypto/LICENSE-dalek) and
[TweetNaCl](../../vendor/xllc-lib/lib/crypto/UNLICENSE).

Run on merged `master` from the repository root. For conformance Rust builds the
independent reference only. The native library and its tests use xllc.

```sh
make setup
mkdir -p build/ed25519
curl -fsSL https://www.rfc-editor.org/rfc/rfc8032.txt -o build/ed25519/rfc8032.txt
cargo fetch --locked --manifest-path verification/crypto/oracle/Cargo.toml
cargo build --offline --locked --release --manifest-path verification/crypto/oracle/Cargo.toml --target-dir build/ed25519/target
python3 verification/crypto/conformance.py build/ed25519/rfc8032.txt build/ed25519/target/release/ragnarox-ed25519-oracle
```

The runner authenticates the RFC bytes and checks the five plain
[Ed25519 examples](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)
with message lengths 0, 1, 2, 1023 and 64. It extracts only the public key,
signature and message. Nine rejection cases per example exercise lengths,
changed messages and signatures, malformed points and noncanonical scalars.

The [Zebra 4.1.0 matrix](https://github.com/ZcashFoundation/ed25519-zebra/blob/d32cb08ea8557a0209f8b71082b59d9a63d3b212/tests/small_order.rs)
pairs eight canonical encodings with the first six noncanonical encodings
from the [upstream utility](https://github.com/ZcashFoundation/ed25519-zebra/blob/d32cb08ea8557a0209f8b71082b59d9a63d3b212/tests/util/mod.rs)
in both point positions. This gives 196 expected acceptances under
[ZIP 215](https://zips.z.cash/zip-0215). The oracle exports the canonical
encodings from the same curve25519-dalek version it uses internally.

The lockfile pins ed25519-zebra 4.1.0 (MIT OR Apache-2.0), crate
SHA-256 `0017d969298eec91e3db7a2985a8cab4df6341d86e6f3a6f5878b13fb7846bc9`,
and all dependencies. The host checks Zebra in release mode and Ragnaröx at
`-O0` and `-O3` against each expected verdict. The two native builds
use distinct library paths. No oracle result is an input to Ragnaröx.

## Three-way Ed25519 benchmark

The [benchmark workflow](../../.github/workflows/bench-ed25519.yml) runs
on pushes to master or manual dispatch on master. Each native Linux
runner publishes its own job summary and artifact. Pull requests and
`make check` do not run the benchmark or require OpenSSL or Rust for
Ed25519. The oracle above remains independent of OpenSSL.

For local reproduction use a native ARM64 or x86-64 host with the
usual xllc prerequisites, Python 3.11+, Git, curl, stable Rust and
Cargo, pkg-config, Clang and OpenSSL 3+ development files. From the
repository root run

```sh
PYTHONPATH=verification/crypto python3 -B -m unittest test_bench_ed25519
make bench-ed25519
```

The target downloads inputs and locked crates, compiles into fresh
scratch space, and writes `summary.md` and `results.json` under
`build/verification/crypto/performance/`. The JSON includes the commit,
architecture, toolchains, flags, input digests, counts, arm order,
elapsed nanoseconds, medians and paired ratios. The benchmark binary
is opt-in through the oracle manifest's `benchmark` feature and uses
the same lockfile. The native bridge and C wrapper use O3. On Linux x86-64,
the project configuration and the C wrapper use `-march=x86-64-v3 -mtune=generic`.
Cargo uses `-C target-cpu=x86-64-v3` for the release runner and its
dependencies. Linux ARM64 uses the [shared Armv8.2-A and SHA3 target](../../docs/development.md). Darwin ARM64 uses compiler defaults. The installed libcrypto
retains its own build settings and runtime dispatch. Its version and
compiler flags come from the linked library.

### Valid signature corpus

[inputs.py](inputs.py) fetches a sparse checkout of the CC0
[JAM v0.8.1 fixtures](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
and authenticates the RFC as above. It checks case inventories and
pins each ordered stream by count and SHA-256 over records of 32 key
bytes, 64 signature bytes, a four-byte little-endian message length
and the message. It retains all occurrences from successful tiny and
full STF cases, including duplicates within a group.

- Assurances sign `jam_available` followed by BLAKE2b-256 of parent
  and bitfield using the prior current validator.
- Reports credentials sign `jam_guarantee` followed by BLAKE2b-256 of
  the original binary work-report. The guarantee slot selects the
  current or previous epoch's validators.
- Disputes judgments and faults sign `jam_valid` or `jam_invalid` and
  the target hash. Verdict age selects the prior state's current or
  previous validators. Culprits sign `jam_guarantee` and the target.
  Culprit and fault keys come from the evidence. Their respective
  tiny and full streams must match exactly before sharing timing rows.
- The RFC group cycles all five plain examples equally.

The runner requires all three implementations to accept every row
before any timing. A failed verdict, missing group, malformed round
or changed input fails the run. ZIP 215 edge cases stay in the separate
conformance suite. Agreement on these valid inputs does not establish
OpenSSL compatibility with the Gray Paper.

### Measurements

One thread measures one signature at a time from the same raw slices.
Each call includes public-key preparation and signature handling.
OpenSSL creates and releases an EVP_PKEY and EVP_MD_CTX per call and
uses one-shot EVP_DigestVerify. Zebra constructs a VerificationKey
and Signature per call. No cached keys, batches or timed fixture I/O.

Each arm traverses the complete group enough times to reach at least
360 calls per round. After excluding one warmup, 12 measured
rounds cover each permutation twice. The runner checks acceptance
counts in every round. Tables show median microseconds per verification
and median within-round Ragnaröx / reference time ratios. Below one
means lower Ragnaröx latency. Shared runner load can move both times
and ratios. These reports do not impose a speed threshold.

## Reproducing the historical comparison

The two-path experiment is archived at
[2769881](https://github.com/jacogr/ragnarox/tree/2769881623404348c5d7c20c56e949fba6581f17/verification/crypto).
To reproduce its four launches and separate full Assurances diagnostics,
use a clean checkout of that revision on native x86-64 Linux with LLVM 21,
stable Rust and the dependencies listed above.

```sh
git switch --detach 2769881623404348c5d7c20c56e949fba6581f17
export LLVM_BIN=/usr/lib/llvm-21/bin RUSTUP_TOOLCHAIN=stable
PYTHONPATH=verification/crypto python3 -B -m unittest test_bench_ed25519 test_vector_trial
make check
make check XLLC="$PWD/verification/crypto/vector-xllc"
python3 -B verification/crypto/vector_trial.py
```

See the [original run](https://github.com/jacogr/ragnarox/actions/runs/52737098457)
and that revision's README for the schedule, control measurements and
limits of the diagnostic phase. Timing depends on CPU and runner load.

## Historical Linux ARM64 diagnosis

The retired manual workflow used local arithmetic symbols and a packed
Linux loop. Reproduce the four-way diagnostic on Linux ARM64 in a
separate checkout with full history. The automatic benchmark above
measures the current upstream verifier.

```sh
git switch --detach a9e282e12af882801e73e29f63d1dd211a94fd29
git submodule update --init --recursive
export LLVM_BIN=/usr/lib/llvm-21/bin RUSTUP_TOOLCHAIN=stable
PYTHONPATH=verification/crypto python3 -B -m unittest test_bench_ed25519 test_arm_trial
make check
python3 -B verification/crypto/arm_trial.py
```

Both libraries use the same compiler, native ARM defaults and bridge.
Both must match the independent answers at O0 and O3 before timing.
Each of four launches shares one CPU and one copy each of stock OpenSSL
and Zebra with normal backend selection. Each workload covers all 24
orders. V/S below one means the archived packed loop took less time than the
historical scalar loop on this host.

The artifact under `build/verification/crypto/arm-trial` includes linked
disassembly, compiler and CPU identity, raw samples and separate full
Assurances stage measurements for each implementation. Stack operand
counts include local storage and register saves. They cannot establish
a cause for a timing difference. Both this trial and the regular Linux
benchmark record available CPU model and part information.
