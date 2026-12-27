<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Ragnaröx

An independent [Join-Accumulate Machine (JAM)](https://graypaper.com/) client in [xllc](https://github.com/jacogr/xllc/) against pinned Gray Paper and JAMNP-S specifications.

Ragnaröx is a joint effort between the maintainer and AI coding agents. The maintainer sets direction, steers each increment and owns decisions; agents help research, implement, test and document the work.

## Q&A

### Is Ragnaröx eligible for the JAM Implementer's Prize?

No. We know that our substantive use of AI coding agents breaks [rule 9 of the JAM Prize](https://jam.web3.foundation/rules), which prohibits substantive generative AI use. We are building Ragnarök with that understanding.

### Why use coding agents?

We want to explore how a maintainer and coding agents can build a substantial protocol implementation together. Agents help turn bounded tasks into code, tests and documentation, while the maintainer directs the work and remains responsible for the result. That makes readable code, explicit decisions and independent verification central to the project.

### Why xllc when it is not one of the listed JAM languages?

[xllc](https://github.com/jacogr/xllc/) is a superset of textual LLVM IR. It's an explicit memory-management language with optional contracts and compiler-assisted diagnostics.

That makes **Set B, “Native code”**, the natural technical fit in our view, alongside languages such as C, C++, Rust and Zig. Nim simply is not listed in the prize's [published language sets](https://jam.web3.foundation/). This is our assessment, not an official classification; [rule 3](https://jam.web3.foundation/rules) allows applications for unlisted languages, but that would not address our use of agents.

### How do you check the implementation?

We use pinned specifications and published vectors, independent test references, native boundary and malformed-input tests, ownership checks, compiler rejection tests and live peer scenarios. `make check` runs the complete verification; Linux CI runs its check groups independently. Passing those checks is evidence for the implemented scope, not a security audit or proof of full JAM conformance.

## License

Choose either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).