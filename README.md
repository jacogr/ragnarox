<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Ragnaröx

An independent [Join-Accumulate Machine (JAM)](https://graypaper.com/) client in [LLVM IR](https://llvm.org/docs/LangRef.html) (utilising the [xllc](https://github.com/jacogr/xllc/) superset) targeting [Gray Paper v0.8.1](https://github.com/gavofyork/graypaper/releases/tag/v0.8.1).

Ragnaröx is a joint effort between the maintainer and AI coding agents. The maintainer sets direction, steers each increment and owns decisions. Agents help research, implement, test and document the work.

## Status

Ragnaröx can encode and decode JAM blocks and state, compute Merkle roots and
run PVM programs in an interpreter. The [state transition function](stf/TRANSITION.md)
derives a new state from a prior state and a signed block. The
[offline replay](verification/stf/README.md#complete-signed-block-replay)
starts from supplied genesis states and checks pinned historical Tiny
traces. Ragnaröx does not yet validate blocks on a live network.

See the [development guide](docs/development.md) for setup, testing, module imports and Gray Paper updates.

## Q&A

### Is Ragnaröx eligible for the JAM Implementer's Prize?

No. We know that our substantive use of AI coding agents breaks [rule 9 of the JAM Prize](https://jam.web3.foundation/rules), which prohibits substantive generative AI use. We are building Ragnaröx with that understanding.

### Why use coding agents?

We want to explore how a maintainer and coding agents can build a substantial protocol implementation together. Agents help turn bounded tasks into code, tests and documentation, while the maintainer directs the work and remains responsible for the result. That makes readable code, explicit decisions and independent verification central to the project.

### Why LLVM IR when it is not one of the listed JAM languages?

LLVM IR lets us manage memory explicitly and express operations at the instruction level. We use [xllc](https://github.com/jacogr/xllc/), a superset of textual LLVM IR that adds optional contracts and compiler-assisted diagnostics.

That makes **Set B, “Native code”**, the natural technical fit in our view, alongside languages such as C, C++, Rust and Zig. Neither LLVM IR nor xllc appears in the prize's [published language sets](https://jam.web3.foundation/). This classification is our own assessment. [Rule 3](https://jam.web3.foundation/rules) allows applications for unlisted languages, but that would not address our use of agents.

## License

Ragnaröx is available under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Third-party dependencies, specifications and test fixtures, including those
under [`vendor/`](vendor/), retain their respective licenses and terms.
