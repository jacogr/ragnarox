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
