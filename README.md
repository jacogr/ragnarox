<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Ragnaröx

An independent [Join-Accumulate Machine (JAM)](https://graypaper.com/) client in [xllc](https://github.com/jacogr/xllc/) targeting [Gray Paper v0.8.1](https://github.com/gavofyork/graypaper/releases/tag/v0.8.1).

Ragnaröx is a joint effort between the maintainer and AI coding agents. The maintainer sets direction, steers each increment and owns decisions; agents help research, implement, test and document the work.

## Getting started

Run `make check` from the repository root on Linux (glibc x86-64 or arm64) or macOS
(Apple silicon). Install Git, Make, curl, tar, sha256sum or shasum, and a native
development toolchain with [Clang supported by xllc](https://github.com/jacogr/xllc/blob/master/docs/distribution.md#host-requirements).
Set `LLVM_BIN` to the directory containing Clang if needed.

Native x86-64 builds require a CPU and operating system supporting
**x86-64-v3**. The project selects `-march=x86-64-v3 -mtune=generic`
through xllc. ARM64 keeps its ordinary CPU settings. These are repository
defaults and do not change the installed compiler. For standalone tests
and builds use [tools/native-xllc](tools/native-xllc) from the root, with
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

`make check` includes setup and runs all tests under `tests/` at both `-O0` and
`-O3`. Linux CI runs the same command. The toolchain test exercises both library
imports.

The [state transitions](stf/README.md) use `-I rx-stf=stf` and typed caller-owned state.

## PVM verification

Ragnaröx and PolkaVM are independent PVM implementations. We use the Gray
Paper to resolve differences in behavior.

On `master`, run `make verify-pvm` to compare the xllc interpreter with the
pinned PolkaVM interpreter. This target runs setup and requires stable Rust,
Cargo and a native linker. The first run downloads the locked reference
dependencies. Build output and the Cargo cache stay in `build/verification/pvm/`.

The separate [PVM workflow](.github/workflows/verify-pvm.yml) runs only on
pushes to `master`. Pull requests and `make check` do not require Rust.

Run `make bench-pvm` on `master` to [compare interpreter timings](verification/pvm/PERFORMANCE.md)
on all 22 workloads. Ragnaröx and PolkaVM use synchronous gas as the sole
execution budget. CI publishes one report per architecture on ARM64 and x86-64.

## Import roots

Ragnaröx modules use the `rx-` prefix. For example, `-I rx-codecs=codecs` makes
`&import <rx-codecs:fixed> { @fixed.read }` available. The [wire types](types/README.md)
use `-I rx-types=types` and the PVM uses `-I rx-pvm=pvm`. Both depend on
the codecs. The [hash functions](lib/hash/README.md) use `-I rx-hash=lib/hash`
independently of these modules. [Merkle trees](merkle/README.md) use
`-I rx-merkle=merkle` and take a hash function as an argument.
The [state trie](trie/README.md) uses `-I rx-trie=trie` and Blake2b-256
from `rx-hash`. These modules use xllc-lib through
`-I lib=vendor/xllc-lib/lib` and LLVM intrinsics through
`-I llvm=vendor/xllc-bindings/bindings/llvm`. For libc imports such as `<string.h>`, use
`-I vendor/xllc-bindings/bindings/libc`. See the [codec guide](codecs/README.md) and
[PVM framing guide](pvm/README.md) for standalone examples.

## Specification updates

Use the released sources under `vendor/graypaper/text/` for protocol decisions.
Advance the submodule to each new release in a reviewed change that accounts for
the affected implementation and tests.

## Q&A

### Is Ragnaröx eligible for the JAM Implementer's Prize?

No. We know that our substantive use of AI coding agents breaks [rule 9 of the JAM Prize](https://jam.web3.foundation/rules), which prohibits substantive generative AI use. We are building Ragnaröx with that understanding.

### Why use coding agents?

We want to explore how a maintainer and coding agents can build a substantial protocol implementation together. Agents help turn bounded tasks into code, tests and documentation, while the maintainer directs the work and remains responsible for the result. That makes readable code, explicit decisions and independent verification central to the project.

### Why xllc when it is not one of the listed JAM languages?

[xllc](https://github.com/jacogr/xllc/) is a superset of textual LLVM IR. It's an explicit memory-management language with optional contracts and compiler-assisted diagnostics.

That makes **Set B, “Native code”**, the natural technical fit in our view, alongside languages such as C, C++, Rust and Zig. xllc simply is not listed in the prize's [published language sets](https://jam.web3.foundation/). This is our assessment, not an official classification; [rule 3](https://jam.web3.foundation/rules) allows applications for unlisted languages, but that would not address our use of agents.

## License

Choose either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
