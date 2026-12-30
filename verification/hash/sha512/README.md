<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# SHA-512 benchmark

Run `make bench-sha512` with the native toolchain, stable Rust, Python
3.11+, pkg-config and OpenSSL 3 or later development files. The separate
Cargo manifest and lockfile apply only to this benchmark. Run offline
tests with `PYTHONPATH=verification/hash python3 -B -m unittest test_bench_blake2b test_bench_sha512`.
The master workflow reports both Linux architectures in
`build/verification/hash/sha512/{summary.md,results.json}`.

## Equivalent work

All three implementations hash the same borrowed bytes in one process
and return all 64 bytes on every call. The contiguous table measures
`@sha512` against one update in each reference. The three-span table
measures `@sha512.parts` against three updates per reference. Each
three-span case uses two 32-byte prefixes and the remaining bytes,
including an empty tail at 64 bytes. All three spans are views into the
same backing buffer. No arm copies them into a new message before hashing.

Rust uses `sha2::Sha512` with default features and a fresh hasher.
OpenSSL fetches SHA512 with its default provider selection and allocates
an EVP context once. Every timed call initializes the digest again,
updates it with each span and finalizes it. Both references retain
normal CPU dispatch. The driver consumes every digest through `black_box`.

## Cases and reporting

Inputs are prefixes of SHAKE256 of the ASCII string `ragnarox/sha512/v1`.
All shapes and both offsets must match Python `hashlib.sha512` before
timing starts. The 105, 107 and 109 byte totals model the two prefixes
plus 41, 43 and 45 byte messages from the pinned JAM signature workloads.
The same shapes cover the RFC 8032 example lengths of 0, 1, 2, 64 and
1023 message bytes. Synthetic data exercises both sides of the 112 and
240 byte padding transitions, the 128 and 256 byte block boundaries
and longer inputs through 64 KiB.

Each case targets 16384 compression blocks per pass including padding.
The [BLAKE2b benchmark](../README.md) describes the shared target flags,
alignment, balanced order, latency, throughput and within-round ratio
calculations. Compare input shapes separately. The raw samples are
paired across implementations within a shape. They do not measure an
end-to-end signature operation or cold provider initialization.

## Compression selection and reproduction

The ordinary report identifies the compressor from the native bridge
object and records SHA512H, SHA512H2, SHA512SU0 and SHA512SU1 counts.
Use LLVM objdump in `LLVM_BIN` or the system `objdump` when unset. For
the wrapper selection checks also run
`PYTHONPATH=verification/hash python3 -B -m unittest test_sha512_selection`.
The [upstream implementation](../../../vendor/xllc-lib/lib/hashing/sha512.xlls)
uses the Clang target feature macro described in the
[development guide](../../../docs/development.md). Keep the
[RustCrypto notices](../../../vendor/xllc-lib/lib/hashing/LICENSE-RustCrypto)
with distributions containing the ARM implementation.

The [Linux trial](https://github.com/jacogr/ragnarox/actions/runs/52754582478)
compared the previous loop, the portable rolling schedule and, where
available, ARM instructions. Both candidates also bulk-copied partial
spans. The ratios include that change. All variants passed the 96 cases
at O0 and O3 before timing. Each release launch ran on CPU 0 with
Clang 21.1.8 and xllc 0.0.261230.0928-0a360ed.

| Host | Candidate | Candidate / previous | Previous / candidate text bytes |
|---|---|---:|---:|
| AMD EPYC 9V74, x86-64-v3 | Portable | 0.623–0.822× | 1750 / 6726 |
| Neoverse-N2, default ARM64 | Portable | 0.584–0.710× | 1388 / 4856 |
| Neoverse-N2, SHA3 and SHA512 | ARM | 0.335–0.419× | 1388 / 2112 |

Each range covers both launches and all 96 paired case medians. Text
sizes include the standalone bridge and its helpers. The ARM candidate
beat both references in 64 cases in both launches. At 64 KiB contiguous
and aligned it took 58.9 µs against 50.8 µs for Rust and 49.5 µs for
OpenSSL. The x86 portable candidate beat Rust in both launches for
36 cases and OpenSSL for none. These results apply to the measured
hosts. The x86 unaligned 111-byte split case showed substantial
launch variation and remains in the raw results.

The manual workflow and candidates are archived at
[a1f708d](https://github.com/jacogr/ragnarox/tree/a1f708d6a2bea94fbd51e22754302474934ea713/verification/hash/sha512/trial).
In a checkout of that revision with submodules initialized, use the
same dependencies as above with Linux LLVM 21 tools.

```sh
export LLVM_BIN=/usr/lib/llvm-21/bin RUSTUP_TOOLCHAIN=stable
make setup
python3 -B verification/hash/sha512/trial/test_sha_trial.py
python3 -B verification/hash/sha512/trial/run.py
```

For object comparisons, generate each candidate using the archived
`generate.variant`, then build the same `verification/hash/sha512/bridge.xlls`
with `-O3 --emit=obj --clang-arg=-fPIC` and the corresponding `rx-hash`
root. Both promoted implementations matched their respective release
objects byte for byte in local Darwin ARM64 builds and Linux cross-builds
with Apple Clang 21. Generic Linux ARM64 and x86-64-v3 objects contained
no SHA-512 extension instructions.
