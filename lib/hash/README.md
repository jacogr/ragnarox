<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Hash functions

[Gray Paper v0.8.1](../../vendor/graypaper/text/notation.tex) defines a hash
as 32 bytes. Import these byte-oriented functions through `-I rx-hash=lib/hash`.
They require only xllc-lib and the LLVM bindings.

For the 32-byte hashes, pass a borrowed `%Bytes` view of any live,
contiguous byte range whose length fits an unsigned 64-bit count.
Input may be unaligned and may
contain zero bytes. An empty view may have a null data pointer. Supply
a separate caller-owned `[32 x i8]` destination. The call writes all
32 bytes, uses fixed stack storage and retains no references.

## Blake2b-256

`@blake2b.256` implements sequential, unkeyed [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693)
Blake2b with a digest length of 32. The length enters the initial state,
so truncating a 64-byte digest gives a different result.

```llvm
&import <rx-hash:blake2b> { @blake2b.256 }

define void @example(&ref [32 x i8] ~digest) {
    @blake2b.256(&s"abc", ~digest)
    ret void
}
```

The compression code is original Ragnaröx xllc under MIT OR Apache-2.0.
The round function and message permutations follow RFC 7693 sections
2.7 and 3. Both paths use one sequence of twelve round calls. At compile
time, x86-64 selects four parallel G functions per half-round. The project
targets x86-64-v3. Other architectures use fixed scalar rounds. There is
no runtime CPU detection. See the [selection measurements](../../verification/hash/README.md#compression-selection)
for the speed and code size tradeoff.

The [standalone consumer](../../tests/hash/blake2b.xlls) checks independent
answers from Python's `hashlib.blake2b(message, digest_size=32).digest()`.
Boundary inputs use `bytes(i % 256 for i in range(length))`.

## Keccak-256

`@keccak.256` implements original Keccak-256 with 24 rounds of
[Keccak-f[1600]](https://keccak.team/keccak_specs_summary.html),
a 136-byte rate and a 64-byte capacity. Its first padding byte is
`0x01`. SHA3-256 uses `0x06`. When only one byte remains in the
rate block, the two padding bits combine to give `0x81`.

```llvm
&import <rx-hash:keccak> { @keccak.256 }

define void @example(&ref [32 x i8] ~digest) {
    @keccak.256(&s"abc", ~digest)
    ret void
}
```

The [Keccak consumer](../../tests/hash/keccak.xlls) uses the same input
pattern with independent answers from `openssl dgst -keccak-256 -binary`
in OpenSSL 4.0.3. Neither implementation requires OpenSSL at build time
or runtime.

## SHA-512

`@sha512(input, out)` and `@sha512.parts(first, second, message, out)`
in `<rx-hash:sha512>` write a separate caller-owned **64-byte** digest.
The latter hashes the three borrowed views in order without separators,
including arbitrary empty or unaligned parts. This supports the Ed25519
verification input R followed by A and the message. Keep all input storage
live through the call. Neither entry point allocates or retains references.

The implementation follows [FIPS 180-4, August 2015](https://doi.org/10.6028/NIST.FIPS.180-4),
sections 4.1.3, 4.2.3, 5 and 6.4. The round constants use the fractional
cube roots specified in section 4.2.3. All three unsigned 64-bit byte
lengths widen before summation and conversion to the 128-bit bit count.
Partial spans fill a private block up to its remaining capacity. Complete
blocks can be read directly from the caller's storage.

The portable compressor processes sixteen rounds per iteration. Its
sixteen-word circular schedule replaces W[t-16] after reading W[t-15],
W[t-7] and W[t-2]. Each round writes two words and rotates the argument
order. Sixteen rounds restore both the schedule and state ordering.

For native ARM64 builds, `tools/native-xllc` selects the two-round ARM
implementation only when Linux reports both SHA3 and SHA512 in AT_HWCAP,
or Darwin reports both corresponding sysctl features. Only the private
compression function has LLVM's `+sha3` attribute. The ARM word pairing
follows [RustCrypto sha2 0.11.3](https://docs.rs/crate/sha2/0.11.3/source/src/sha512/aarch64_sha3.rs),
which credits Mbed TLS. See [the upstream MIT license](LICENSE-RustCrypto).

Selection happens at compile time. Native ARM binaries built with these
extensions require a compatible CPU wherever they run. For distribution
to generic ARM64 hosts use `SHA512_PORTABLE=1` with Make or the wrapper.
An explicit target, a CPU override, an unavailable feature probe
or an unconfigured xllc invocation uses the portable compressor.
The wrapper also skips host flags when the root source or any test
source in a test directory contains the word `triple`, even in a comment.
The [benchmark notes](../../verification/hash/sha512/README.md) include
the measured tradeoffs and historical trial instructions.

The [tests](../../tests/hash/sha512.xlls) compare both interfaces against
Python `hashlib.sha512` for empty input, `abc`, the 111/112-byte padding
boundary and single and multiple block boundaries.

## Standalone tests

After `make setup`, run the hash tests from the repository root.

```sh
tools/native-xllc test tests/hash -O3
```
