<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Hash functions

[Gray Paper v0.8.1](../../vendor/graypaper/text/notation.tex) defines a hash
as 32 bytes. Import these byte-oriented functions through `-I rx-hash=lib/hash`.
They require only xllc-lib and the LLVM bindings.

Pass a borrowed `%Bytes` view of any live, contiguous byte range whose
length fits an unsigned 64-bit count. Input may be unaligned and may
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

## Standalone tests

After `make setup`, run from the repository root with only these imports.

```sh
tools/native-xllc test tests/hash -O3 \
  -I rx-hash=lib/hash -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm
```
