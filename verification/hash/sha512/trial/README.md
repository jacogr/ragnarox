<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Manual SHA-512 compression trial

Use the [ordinary benchmark](../README.md) dependencies plus LLVM tools
in `LLVM_BIN`. The manual workflow runs only on master. On native Linux
from the repository root run

```sh
export LLVM_BIN=/usr/lib/llvm-21/bin RUSTUP_TOOLCHAIN=stable
make setup
python3 -B verification/hash/sha512/trial/test_sha_trial.py
python3 -B verification/hash/sha512/trial/run.py
```

Append `--check` to the final command to run both digest preflights
without timing. Generated modules and binaries live in a temporary
directory. The trial does not install code or change the public hash.

## Implementations

The generator checks the SHA-256 of the current SHA-512 module before
replacing its compression function in the candidates. Both candidates
copy a partial span up to the next block boundary with LLVM memcpy.
The source is a borrowed input and the destination is a private block.
Full blocks still pass directly to compression. Each candidate therefore
measures the combined change to compression and partial buffering.

- **current** uses the unmodified public module.
- **portable** advances sixteen FIPS 180-4 rounds at a time. At round t
  the oldest of sixteen words is replaced using offsets 0, 1, 9 and
  14 modulo 16. Rotating the eight state arguments makes the two
  updated words the next A and E. Sixteen steps restore both index orders.
- **arm** processes two rounds per word pair with SHA512H, SHA512H2,
  SHA512SU0 and SHA512SU1. The lane order follows
  [RustCrypto sha2 0.11.3](https://docs.rs/crate/sha2/0.11.3/source/src/sha512/aarch64_sha3.rs),
  which credits Mbed TLS. See [the upstream MIT license](LICENSE-RustCrypto).
  Only the non-inlined compression function has LLVM's +sha3 attribute.
  Linux AArch64 requires both HWCAP_SHA3 and HWCAP_SHA512 in AT_HWCAP.
  The driver checks before generation and again before loading. Local
  Apple ARM64 checks the corresponding sysctl flags. All other hosts
  omit this candidate. No architecture-wide target flags change.
- **sha2 and OpenSSL** use the ordinary driver's full reference calls,
  normal CPU dispatch and complete digest consumption.

## Measurements

Linux binds the driver and its children to one allowed CPU. Each O0 and
O3 library must pass all 96 contiguous and three-span cases at both
alignments against Python hashlib before timing. Each release process
rechecks the inputs. Private shared libraries expose only the two bridge
symbols. The driver resolves each symbol by handle and verifies its
provider with dladdr. All Ragnaröx variants use the same indirect call
site for each input shape.

Two release launches reverse mapping order, the list of size/offset pairs
and the round sequence. Each case has one excluded warmup followed by
eight rounds for four arms or ten rounds for five arms. Each implementation
occupies each position twice and follows each other implementation twice
within the round orders. Each comparison uses equal calls, bytes and spans.

The workflow publishes `build/verification/hash/sha512-trial/` with linked
disassembly, standalone bridge text sizes, capability result, CPU metadata,
build flags, digests, raw nanoseconds, per-call latency, throughput and
median paired ratios for each launch. In the JSON, order digits index the
arms array. A ratio below one means the numerator took less time. Keep
both launches visible when interpreting reference drift or close results.
