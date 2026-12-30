<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Is-Authorized invocation

Use `@isauthorized.run(config, wire, core, services, scratch)` from
`<rx-stf:isauthorized>` for [Appendix B ΨI](../vendor/graypaper/text/pvm_invocations.tex).
Provide the canonical package bytes, a valid core index and a read-only
service journal. Keep the package, journal, page pool and output buffer
disjoint and live through the call. Successful output borrows the
caller-supplied output buffer until reuse.

The package supplies the authorization host and code hash. Resolve
that hash at the context lookup slot, independently of the host's
current code. Missing historical code returns BAD (5), and a blob
over 196608 bytes returns BIG (6). Neither consumes execution gas.

The standard invocation starts at PC 0 with the profile authorization
gas allowance and a two-byte little-endian core argument. It exposes
gas, heap growth and [package fetch](../pvm/README.md#preparing-fetch-inputs).
All other identifiers follow the common unknown branch. Return the
[Appendix C](../vendor/graypaper/text/serialization.tex) result tag
and consumed gas. Output is tag 0, exhaustion is 1 and panic is 2,
including malformed code. Invalid invocation inputs or a malformed
journal raise State. A short page pool or output buffer raises Resources.
Authorization pool transitions remain separate.

See the [guest programs and historical boundary cases](../tests/stf/isauthorized.xlls).
