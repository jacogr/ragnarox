<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline Ed25519 verification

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
the same lockfile. The native bridge and C wrapper use O3. On x86-64,
`tools/native-xllc` and the C wrapper use `-march=x86-64-v3 -mtune=generic`.
Cargo uses `-C target-cpu=x86-64-v3` for the release runner and its
dependencies. ARM64 uses compiler defaults. The installed libcrypto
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

## Manual x86-64 vector trial

[Trial Ed25519 vector](../../.github/workflows/trial-ed25519.yml) runs only
by manual dispatch on master. It accepts no inputs. One native Linux
x86-64 job tests two configurations at the same SHA. Both use the normal
x86-64-v3 settings. Only the candidate adds `-Ded25519_vector` through
[vector-xllc](vector-xllc). Normal builds and the published three-way
benchmark retain the scalar path.

To reproduce on native Linux x86-64 with LLVM 21, the normal build
dependencies, pkg-config, OpenSSL 3 and stable Rust, run from the root.

```sh
export LLVM_BIN=/usr/lib/llvm-21/bin RUSTUP_TOOLCHAIN=stable
PYTHONPATH=verification/crypto python3 -B -m unittest test_bench_ed25519 test_vector_trial
make check
make check XLLC="$PWD/verification/crypto/vector-xllc"
python3 -B verification/crypto/vector_trial.py
```

### One process per launch

The trial uses one authenticated input set, two private shared libraries
and one executable with the normal OpenSSL shim and locked Zebra. The
only public function in each library is `rx_ed25519`. The loader resolves
the same symbol separately on each local handle, checks the file behind
each pointer, requires distinct addresses and reports relative offsets
for comparison with the exported symbol tables. The trial checks actual
calls from the joint loop and packed products in the linked candidate.
It archives both disassemblies and the executable symbol maps.

Both configurations run locked conformance at O0 and O3. The final
shared libraries also check the expected raw byte-slice answers, including
the rejection cases. Before each launch, check the pinned stream hashes.
Each launch checks all records with all four implementations before the
first warmup. No key or signature preparation is cached in these timings.
Both Ragnaröx paths pay the same indirect call overhead. OpenSSL and
Zebra retain their normal optimized implementations.

Pin one CPU and launch the same driver four times. Map scalar first,
then vector first twice, then scalar first. Alternate workload direction
and rotate the starting block. For each workload exclude one warmup and
run all 24 permutations of S (scalar), V (vector), O (OpenSSL) and Z
(Zebra). Each four-round block balances every position and every ordered
immediate predecessor within a round. Run whole passes to reach at least
360 calls per arm. Check the acceptance count after each timed interval.

The artifact in `build/verification/crypto/trial/` includes CPU and build
metadata, raw nanoseconds, paired ratios for every round, medians by
launch, reference times by position and predecessor, and the linked
code evidence. The summary uses the median of four launch medians and
shows each launch separately for V/S and both reference controls.
A ratio below one means the numerator took less time. Retain all launches
including outliers. This experiment never changes defaults.

### Diagnostic limits

Only after all primary samples finish, run a separate binary on full
Assurances. It directly links a vector diagnostic bridge. Verify the raw
verdicts, digest, reduced challenge, S and both cofactored equations before
measurement. Exclude one warmup and alternate which side runs first for
12 measured pairs. Record a fresh complete verification baseline in that
binary, then compare individual operations using precomputed inputs.

The reference column uses Zebra for whole verification and key parsing,
sha2 for SHA-512 and the locked Dalek public operations for R decoding,
scalar parsing, reduction, joint multiplication and the cofactored finish.
The key stage includes Zebra key construction. Ragnaröx decodes negative
points, while Dalek decodes positive R and subtracts in the opposite
direction at the finish. Standalone stages include different ABI, copying,
cache and intermediate materialization costs. The raw path includes
signature preparation. A stage sum is only an estimate of the full cost.
Report the signed residual for each side as diagnostic raw time minus the
sum of the seven stage medians. Keep this table separate from primary
end-to-end results.
