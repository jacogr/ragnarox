<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Development guide

## Getting started

Run `make check` from the repository root on Linux (glibc x86-64 or arm64) or macOS
(Apple silicon). Install Git, Make, curl, tar, sha256sum or shasum, and a native
development toolchain with [Clang supported by xllc](https://github.com/jacogr/xllc/blob/master/docs/distribution.md#host-requirements).
Set `LLVM_BIN` to the directory containing Clang if needed.

Linux x86-64 builds require a CPU and operating system supporting
**x86-64-v3**. The project selects `-march=x86-64-v3 -mtune=generic`
through xllc. Darwin ARM64 uses compiler defaults.

Native **Linux ARM64 requires Armv8.2-A plus SHA3 and SHA-512**.
The [project configuration](../xllc.jsonc) supplies `-march=armv8.2-a+sha3 -mtune=generic` to Clang.
This enables the Armv8.2-A baseline including CRC, LSE atomics and RDM,
plus SHA-1, SHA-256, SHA3 and SHA-512. Selection is static. Binaries
require a compatible execution host even when built elsewhere.
xllc selects the machine group for each root by its effective target,
including explicit and source-declared triples. Darwin and WebAssembly
keep compiler defaults. Explicit machine options replace the entire group.
Pass the same options to inspection, expansion and compilation. Use
`--no-config` with explicit imports to omit the project defaults.

The [benchmark target settings](../verification/native_target.py) give
source-built C shims the same Clang flags. Cargo applies
`-C target-cpu=generic -C target-feature=+crc,+dpb,+lor,+lse,+pan,+ras,+rdm,+sha2,+sha3,+vh`
to Rust drivers and dependencies, including PolkaVM, Zebra and the hash
references. System OpenSSL and libsodium retain their optimized dispatch.

To reproduce the CPU and fusion settings used by Make, run
[tools/native-xllc](../tools/native-xllc) from the root, with
`XLLC=/path/to/xllc` if needed.

`make setup` initializes the Gray Paper, xllc-lib, xllc-bindings and ark-vrf
at the commits recorded in Git. It resolves the xllc nightly once per invocation and verifies the
archive checksum before installing a new version under `build/`. To reuse a local
compiler without contacting the nightly service, run `make check XLLC=/path/to/xllc`.

Use xllc with target feature guards such as
`&cfg(feature = "__ARM_FEATURE_SHA512")`, command-line defines and
`align 16` on typed callbacks and local frames. Use a nightly with project root
discovery, `targets` and `--no-config`. Setup checks the PVM
and Ed25519 bridges so older compilers that reject the SHA-512 feature
guard fail before the full test run.
Make, `tools/native-xllc` and direct xllc invocations default to one
instruction per prepared handler. To enable fusion, use
`make check PVM_FUSION=1`, set `PVM_FUSION=1` for the native wrapper,
or pass `-Dpvm_fusion` directly to xllc.
Prepared handlers always use LLVM `musttail` dispatch.

Pull requests run `make check-release` to test every file under `tests/` at
`-O3`. Pushes to `master` run `make check`, which runs the same suite at
`-O0` and `-O3` after a single setup. Locally, use `make check-debug` for
`-O0` alone. Each target includes setup.

The [state transitions](../stf/README.md) use `-I rx-stf=stf` and typed caller-owned state.

## PVM verification

Ragnaröx and PolkaVM are independent PVM implementations. We use the Gray
Paper to resolve differences in behavior.

On `master`, run `make verify-pvm` to compare the Ragnaröx interpreter with the
pinned PolkaVM interpreter. This target runs setup and requires stable Rust,
Cargo and a native linker. The first run downloads the locked reference
dependencies. Build output and the Cargo cache stay in `build/verification/pvm/`.

The separate [PVM workflow](../.github/workflows/verify-pvm.yml) runs only on
pushes to `master`. Pull requests and `make check` do not require Rust.

Run `make bench-pvm` on `master` to [compare interpreter timings](../verification/pvm/PERFORMANCE.md)
on all 22 workloads. Ragnaröx and PolkaVM use synchronous gas as the sole
execution budget. CI publishes one report per architecture on ARM64 and x86-64.

## Import roots

After setup, xllc discovers [xllc.jsonc](../xllc.jsonc) from the current
directory or its parents. Run source commands directly from the checkout.
Source paths are relative to the working directory. Configured imports
are relative to the configuration file.

```sh
build/xllc check stf/history.xlls
build/xllc inspect stf/history.xlls --symbol @history.apply --json
(cd stf && ../build/xllc check history.xlls)
```

The JSON inspection output lists the configuration path and the origin of
each effective root. A named `-I` replaces that mapping and leaves the other
roots available. Unnamed directories combine. Both layers must exist.
Use `--no-config` and supply every required `-I` for an isolated build.
These [xllc rules](https://github.com/jacogr/xllc/blob/master/docs/inputs.md#project-roots)
also apply through the wrapper. Use `inspect --json` to check the effective
machine arguments and their origin under `settings.machine`.

Ragnaröx modules use the `rx-` prefix. For example, `-I rx-codecs=codecs` makes
`&import <rx-codecs:fixed> { @fixed.read }` available. The [wire types](../types/README.md)
use `-I rx-types=types` and the PVM uses `-I rx-pvm=pvm`. Both depend on
the codecs. Import BLAKE2b-256, Keccak-256 and SHA-512 directly from
`<lib:hashing/blake2b>`, `<lib:hashing/keccak>` and `<lib:hashing/sha512>`.
Use `<lib:crypto/ed25519>` for signature verification. Only the project
[Bandersnatch bridge](../lib/crypto/bandersnatch/README.md) needs
`-I rx-crypto=lib/crypto`. [Merkle trees](../merkle/README.md) use
`-I rx-merkle=merkle` and take a hash function as an argument.
[Erasure coding](../erasure/README.md) uses `-I rx-erasure=erasure`.
The [state trie](../trie/README.md) uses `-I rx-trie=trie` and Blake2b-256
from xllc-lib. These modules use xllc-lib through
`-I lib=vendor/xllc-lib/lib` and LLVM intrinsics through
`-I llvm=vendor/xllc-bindings/bindings/llvm`. For libc imports such as `<string.h>`, use
`-I vendor/xllc-bindings/bindings/libc`. See the [codec guide](../codecs/README.md) and
[PVM framing guide](../pvm/README.md) for standalone examples.

## Hash and signature checks

The [digest tests](../tests/hash) cover unkeyed BLAKE2b with a 32-byte
output parameter, legacy Keccak-256 with the `0x01` suffix, and SHA-512.
The Keccak cases include the final rate byte where padding combines into
`0x81`. The two streaming APIs borrow the digest from the state until
it is reinitialized. The [Ed25519 checks](../verification/crypto/README.md)
exercise JAM acceptance rules independently of signature timings.

## Specification updates

Use the released sources under `vendor/graypaper/text/` for protocol decisions.
Advance the submodule to each new release in a reviewed change that accounts for
the affected implementation and tests.
