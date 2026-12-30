<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Ed25519 verification arithmetic

These internal helpers operate on public verification inputs only. They
branch on public values. Do not use them for secret-key operations.

The arithmetic follows [TweetNaCl.js 1.0.3, nacl.js](https://github.com/dchest/tweetnacl-js/blob/5bf1ff5fa15e89ae249401b0d5aa54c5c5955041/nacl.js),
ported in 2014 by Dmitry Chestnykh and Devi Mandiri from TweetNaCl
20140427. The upstream code is public domain. See the verbatim
[Unlicense](UNLICENSE).

## Field representation

[ed25519field.xlls](ed25519field.xlls) ports unpack25519, A, Z, M,
car25519 and the reduction in pack25519. Sixteen little-endian signed
64-bit limbs represent powers of 65536 modulo p = 2^255 − 19. Arithmetic
right shift and masking replace floating-point floor division and its
offset. The wrap factor is 38 because 2^256 = 2p + 38. Equality and
parity use reduced limbs directly, skipping the byte packing step.

Keep each input limb within ±2^19, including after any deferred addition
or subtraction. A product coefficient has magnitude at most 16 × 2^38.
After folding high powers, 39 × 16 × 2^38 is below 2^48. The incoming
carry stays below 2^33. Limb 15 has no high partner, so its first outgoing
carry has magnitude below 2^27. The wrapped contribution to limb zero
is below 38 × 2^27. On the second pass the first carry is below 2^17
in magnitude, the next is at most 2, and subsequent carries are at most
1. The result has limbs in [0,65535] except limb zero in [−38,65573].
Even four such limbs summed with either sign fit the input bound.

For normalization three carry passes suffice. After the first pass only
limb zero can be outside the radix, by at most 9 × 38. A second wrap of
+38 requires a positive carry from limb zero through all higher limbs,
leaving their digits zero and the low digit small. A negative wrap
similarly leaves high digits full and the low digit near 65535.
The third pass yields a 256-bit representative below 3p. Two conditional
subtractions produce the unique value below p.

## Extended points

[ed25519point.xlls](ed25519point.xlls) ports pow2523, unpackneg, add,
scalarmult and the base point from scalarbase. Coordinates are (X,Y,Z,T)
with x = X/Z, y = Y/Z and XY = ZT. The constants D, D2, I, X and Y
retain the upstream limbs. Addition takes two immutable points and
returns a fresh point. Inputs from decoding or multiplication have
absolute limb values at most 65573. The largest sum or difference
before a product is 2Z₁Z₂ ± 2dT₁T₂, at most three such limbs after
the multiplications, within the field bound.

The public scalar bit selects the double and sum directly in place of
two conditional swaps. Decoding returns the negated point, retaining
the original bytes separately for the challenge. As in unpackneg, a
second square-root candidate is needed only if the first fails.
[ZIP 215](https://zips.z.cash/zip-0215) permits unreduced y and both
signs for x = 0. Check the cofactored difference with three doublings
and X = 0, Y = Z, Z ≠ 0, avoiding inversion and re-encoding.
