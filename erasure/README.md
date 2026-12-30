<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Erasure coding

Use `-I rx-erasure=erasure`. This module implements the
[Gray Paper v0.8.1 erasure coding appendix](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/erasure_coding.tex).

## Encoding

Allocate one caller-owned `%ErasureField` (262,142 bytes) and call
`@erasure.init(field)` from [field](field.xlls). Initialization requires
exclusive access. Share the initialized tables read-only across calls.
The polynomial basis uses x^16 + x^5 + x^3 + x^2 + 1 and the wire words
use the sixteen Cantor vectors in the appendix.

[Shards](shards.xlls) exposes `@erasure.originals(v)` for
`eq:ecoriginalshards`. The caller selects the active validator count
for the chain profile. The standalone codec accepts multiples of three
from 6 through 1,023. It returns the greatest divisor d of 2,052 at most
v/3 + 1. Invalid counts return `none`.

Call `@erasure.encode(field, v, data, out)` with a multiple of 2d bytes.
Apply any protocol padding before this call. For a chunk width of
`data.len / d`, provide at least `v * width` disjoint output bytes.
The returned view borrows exactly that prefix of `out`. Invalid counts,
incomplete stripes and short storage return `none` before writing.
The empty blob gives v empty chunks. The interpolation plan is local
to each call and occupies less than 16 KiB.

The first d contiguous chunks reproduce the input. Following
`eq:transpose` and `eq:erasurecoding`, the little-endian pairs at each
common byte offset form one message. Round d up to a power of two n,
fill points d through n − 1 with zero, and evaluate the interpolant at
n + i − d for each remaining validator i. Each Lagrange coefficient
uses the product of differences at the target, divided by its own
factor and the product of the other differences at its sample.
One set of coefficients applies across all pair offsets.

## Independent vectors

Run the [focused cases](../tests/erasure/encode.xlls) at both levels.

```sh
tools/native-xllc test tests/erasure/encode.xlls -O0
tools/native-xllc test tests/erasure/encode.xlls -O3
```

The expected bytes come from
[reed-solomon-simd 3.1.0](https://docs.rs/reed-solomon-simd/3.1.0/).
Generate byte i as `(37*i + floor(i/11) + 19) mod 256`, starting at
zero. Split the input into d equal contiguous chunks. For every even
offset in a chunk use `LowRateEncoder::new(d, v-d, 2, Naive::new(), None)`
and feed the two bytes at that offset from each original in order.
Append each recovery pair to its respective parity chunk in iterator
order. Concatenate originals then parity. Using two-byte shards avoids
any wider SIMD lane layout. The 4,104-byte cases have these SHA-256
digests over the entire output.

| Validators | Originals | Chunk bytes | SHA-256 |
| ---: | ---: | ---: | --- |
| 6 | 3 | 1368 | `11c46d6d3781c9ec25fcb57d3858f0092590aec993558ff02ae7a83930d15d32` |
| 1020 | 228 | 18 | `33ef3525b5d42b3b961181b539558ed271558b8730c1d288f41fbe145fa20be2` |
| 1023 | 342 | 12 | `e00dc3831f05df9fd2e49f70a33db470172f36d48d6f971355f9cfaf51378d9d` |

## Indexed recovery

`@erasure.recover(field, v, chunks, out)` from [shards](shards.xlls)
implements `eq:erasurecodinginv`. Supply exactly d distinct
`%IndexedChunk` entries in any order. Each entry contains an unsigned
validator index below v and a borrowed byte view. Select and authenticate
the threshold subset before calling. The codec alone cannot detect
tampering with a correctly sized payload.

Provide d times the common even chunk width in disjoint writable storage.
Keep all input descriptors, bytes and tables immutable during recovery.
Invalid counts, repeated or out-of-range indices, mismatched widths,
partial pairs and short storage return `none` before writing. Empty chunks
still require a complete threshold set. The result borrows just the
reconstructed prefix of the output. In addition to the local plan, recovery
uses an 8,184-byte position table.

The supplied validator indices select interpolation points, skipping the
same implicit zeros as encoding. Reinsert those zeros to complete the
domain. Copy known originals and evaluate missing ones at their original
indices. This restores the original blob including any caller padding.

Run the [recovery cases](../tests/erasure/recover.xlls) at both levels.

```sh
tools/native-xllc test tests/erasure/recover.xlls -O0
tools/native-xllc test tests/erasure/recover.xlls -O3
```
