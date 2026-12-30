<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# BLAKE2b-256 benchmark

See the [SHA-512 benchmark](sha512/README.md) for contiguous and three-span hashing.

Run `make bench-blake2b` from the repository root with the usual native
toolchain, Python 3.11+, stable Rust, pkg-config and libsodium development
files. Run the offline analysis tests with
`PYTHONPATH=verification/hash python3 -B -m unittest test_bench_blake2b`.
The master workflow runs on native Linux x86-64 and ARM64. It publishes
`build/verification/hash/blake2b/{summary.md,results.json}` with CPU and
tool versions, build flags, linked libsodium version and raw elapsed times.

A release-mode Rust driver calls three unkeyed, sequential one-shot APIs
on the same borrowed slice in one process.

- Ragnaröx uses a thin ABI bridge to `@blake2b.256` from `<lib:hashing/blake2b>` at O3.
- `blake2b_simd` uses its default features and a reusable `Params` with
  `hash_length(32)`. Each `hash` initializes and finishes a new message.
- The system libsodium uses `crypto_generichash_blake2b` with a 32-byte
  output and a null, zero-length key after `sodium_init`.

The digest size is an initialization parameter. No arm truncates a
64-byte hash, caches message state or batches messages. Each call consumes
the complete digest through Rust's `black_box`. The usual x86-64-v3 target
applies to Ragnaröx and Rust. Linux ARM64 uses the [shared Armv8.2-A and SHA3 target](../../docs/development.md). Darwin ARM64 uses compiler defaults. Reference
libraries retain normal runtime dispatch.

## Inputs and measurements

Use deterministic prefixes of SHAKE256 of the ASCII string
`ragnarox/blake2b-256/v1`. Before any timing, all three arms must match
Python `hashlib.blake2b(message, digest_size=32)` for every length at
offsets zero and one from a 64-byte boundary. The suite includes empty
and single-byte messages, 32-byte digests, the 36- and 64-byte inputs in
[Safrole scheduling](../../stf/safroleschedule.xlls), both sides of 128
and 256 bytes, and 1, 4 and 64 KiB preimage examples. The 407, 439, 471,
1868 and 49635 byte lengths occur in encoded work reports from the
[pinned Reports fixtures](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd/stf/reports).
The synthetic bytes measure length effects independently of serialization.

Each size and offset has one excluded warmup pass per arm followed by all
six orders and then their reverse sequence. Each pass hashes the same
message repeatedly with a fixed call count targeting 16384 compression
blocks. The timer excludes allocation of inputs, validation and reporting.
Digits in each order index the JSON `arms` array from zero.

Latency is median elapsed nanoseconds per call. Payload throughput in
MiB/s uses that latency and is zero for empty input. Each ratio is the
median of twelve within-round Ragnaröx/reference elapsed time ratios.
Values below one favor Ragnaröx. This is a hot-input microbenchmark.
Shared host load can affect results and there is no speed threshold.

## Compression selection

The [one-process trial](https://github.com/jacogr/ragnarox/actions/runs/52748689416)
compared the original scalar loop with fixed scalar rounds and four-lane
vector rounds. Both candidates forced compression inlining. The results
include that change. All three used the same one-shot wrapper and passed
the digest checks at O0 and O3. Only O3 was timed, pinned to one logical
CPU per runner with Clang 21.1.8 and xllc 0.0.261230.0928-0a360ed.

| Linux runner | Selected | Loop / selected | Fixed / four-lane | Loop / fixed / four-lane text bytes |
|---|---|---:|---:|---:|
| Neoverse-N2, default ARM64 flags | Fixed scalar | 1.099–1.233× | 0.512–0.545× | 1,548 / 12,512 / 9,144 |
| AMD EPYC 7763, x86-64-v3 | Four-lane | 1.396–1.497× | 1.067–1.161× | 2,006 / 16,134 / 8,582 |

Each range spans 38 medians of paired elapsed-time ratios, one for each
size and offset above. Values above one favor the denominator. The selected
implementation was fastest in all 38 cases on its runner. These observations
apply to those CPUs and compiler flags. The extra code size is the cost of
specializing twelve rounds. Sizes cover each standalone bridge object's
text section, including common helpers and excluding constant data.

The [historical trial source](https://github.com/jacogr/ragnarox/tree/b8d80bfeea2f6211e3de53a1f29ac3fda345d962/verification/hash/trial)
and its manual workflow were retired after selection. To reproduce the
comparison, use a checkout of that revision with submodules initialized,
Python 3.11+, stable Rust, Clang 21 and the system `size` command.

```sh
make setup
python3 -B verification/hash/trial/test_trial.py
python3 -B verification/hash/trial/run.py
```

The historical runner writes raw samples and the summary under
`build/verification/hash/trial/`. For a code comparison, generate the two
modules with that revision's `generate.variants` and compile the same
`verification/hash/bridge.xlls` twice per target, changing only the
`rx-hash` import root. At O3 with `--emit=obj --clang-arg=-fPIC`, the
promoted source matched the selected trial module byte for byte in
local Linux cross-builds for both targets using Apple Clang 21.
The ongoing master comparison above uses independent reference libraries.
