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

Native x86-64 builds require a CPU and operating system supporting
**x86-64-v3**. The project selects `-march=x86-64-v3 -mtune=generic`
through xllc. Native ARM64 builds keep ordinary CPU settings except for
[SHA-512 compression](../lib/hash/README.md), which uses hardware instructions
when the host reports both SHA3 and SHA512. Set `SHA512_PORTABLE=1` for
distribution to generic ARM64 hosts. These are repository defaults and do not change the installed compiler.
For standalone tests
and builds use [tools/native-xllc](../tools/native-xllc) from the root, with
`XLLC=/path/to/xllc` if needed.

`make setup` initializes the Gray Paper, xllc-lib and xllc-bindings at the commits
recorded in Git. It resolves the xllc nightly once per invocation and verifies the
archive checksum before installing a new version under `build/`. To reuse a local
compiler without contacting the nightly service, run `make check XLLC=/path/to/xllc`.

Use xllc with configuration guards, command-line defines and support for
`align 16` on typed callbacks and local frames. We tested nightly
`0.0.261228.2054-5408478`. Setup checks the PVM imports and guards.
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

From the repository root, `tools/native-xllc` supplies the project imports
for build, test, check, inspect and expand. For example, run
`tools/native-xllc inspect stf/history.xlls --symbol @history.apply`.
If you pass any `-I`, provide the complete list for that invocation.

Ragnaröx modules use the `rx-` prefix. For example, `-I rx-codecs=codecs` makes
`&import <rx-codecs:fixed> { @fixed.read }` available. The [wire types](../types/README.md)
use `-I rx-types=types` and the PVM uses `-I rx-pvm=pvm`. Both depend on
the codecs. The [hash functions](../lib/hash/README.md) use `-I rx-hash=lib/hash`
independently of these modules. The [Ed25519 arithmetic](../lib/crypto/README.md)
uses `-I rx-crypto=lib/crypto`. [Merkle trees](../merkle/README.md) use
`-I rx-merkle=merkle` and take a hash function as an argument.
[Erasure coding](../erasure/README.md) uses `-I rx-erasure=erasure`.
The [state trie](../trie/README.md) uses `-I rx-trie=trie` and Blake2b-256
from `rx-hash`. These modules use xllc-lib through
`-I lib=vendor/xllc-lib/lib` and LLVM intrinsics through
`-I llvm=vendor/xllc-bindings/bindings/llvm`. For libc imports such as `<string.h>`, use
`-I vendor/xllc-bindings/bindings/libc`. See the [codec guide](../codecs/README.md) and
[PVM framing guide](../pvm/README.md) for standalone examples.

## Specification updates

Use the released sources under `vendor/graypaper/text/` for protocol decisions.
Advance the submodule to each new release in a reviewed change that accounts for
the affected implementation and tests.
