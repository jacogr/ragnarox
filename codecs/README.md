<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Standalone codecs

These modules implement the wire rules in [Gray Paper v0.8.1, Appendix C, Common Terms](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex#L3-L123). The schema chooses the types, widths, counts, bounds, tag assignments and ordering. The wire carries only the information the schema requires.

## Run the examples

From the repository root, `make setup` initializes the pinned submodules and installs the xllc nightly under `build/`. Run just the codec suite or the composite example with the two import roots below.

```sh
make setup
tools/native-xllc test tests/codecs -I rx-codecs=codecs -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm -O0
tools/native-xllc test tests/codecs -I rx-codecs=codecs -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm -O3
tools/native-xllc test tests/codecs/composite.xlls -I rx-codecs=codecs -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm
```

With an existing compiler, use `make setup XLLC=/path/to/xllc` and prefix each standalone command with `XLLC=/path/to/xllc`.
The launcher supplies `-march=x86-64-v3 -mtune=generic` on x86-64, which
requires v3 support. ARM64 keeps its default CPU settings. For the full repository suite, run `make check`.

A separate consumer can point the same named import roots at absolute directories. This example imports only the symbols it uses.

```llvm
&import <rx-codecs:fixed> { @fixed.read }
&import <lib:reader> { %Reader, @reader.from }

&test "a little-endian u16" {
	~r: %Reader = @reader.from(&s"\34\12")
	&try(success = 4660) @fixed.read(~r, 2)
}
```

## Common Terms coverage

Each module name below is relative to `<rx-codecs:…>`. For paired operations, replace `read` with `write` for the encoder. Fixed collection counts are exact. Variable counts are canonical general naturals checked against an inclusive caller-supplied maximum before traversal.

| Term | Public entry points and schema choices | Runnable example |
| --- | --- | --- |
| Bare none and tuples | Bare none consumes zero bytes. Concatenate tuple fields in schema order without extra framing. | [Composite](../tests/codecs/composite.xlls) |
| Booleans and optionals | `discriminator` provides `@bool.read`. Only `00` and `01` are valid. An optional uses this flag and includes the field only when present. A present empty blob is `01 00`. | [Presence and absence](../tests/codecs/discriminator.xlls) |
| General naturals | `natural` provides `@natural.read` and `@natural.size`. Values span 0 through 2⁶⁴−1 in one to nine bytes. Longer encodings of the same value fail. | [Boundary vectors](../tests/codecs/natural.xlls) |
| Discriminators | `discriminator` provides `@tag.read` with an inclusive maximum. The caller must also reject gaps in sparse domains. | [Sparse variants](../tests/codecs/discriminator.xlls) |
| Octets | `bytes` provides `@bytes.read.fixed` and `@bytes.read.variable`. Counts are in octets. Fixed payloads are copied verbatim. | [Byte sequences](../tests/codecs/bytes.xlls) |
| Bit sequences | `bits` provides `@bits.read.fixed`, `@bits.read.variable`, `@bits.at` and `@bits.pack`. Counts are in bits. Bit zero is the low bit of the first octet. Unused high bits must be zero. | [Packed views](../tests/codecs/bits.xlls) |
| Typed sequences | `sequence` provides `@sequence.read.fixed` and `@sequence.read.variable`. The count measures elements, including those occupying zero bytes. | [Records and naturals](../tests/codecs/sequence.xlls) |
| Sets | `set` provides `@set.read.fixed` and `@set.read.variable`. Use the framing specified by the schema. Both operations require strict ordering. | [Numeric and byte keys](../tests/codecs/set.xlls) |
| Small dictionaries | Use `@set.read.variable` and `@set.write.variable` with a concrete pair type. The count measures pairs. Encode each key followed by its value. | [Key-only comparison](../tests/codecs/dictionary.xlls) |
| Fixed-width naturals | `fixed` provides `@fixed.read` for unsigned widths of 0 through 8 octets. Only zero fits width zero. Values must fit without truncation. | [Scalar widths](../tests/codecs/fixed.xlls) |
| Wider and recursive fixed widths | `@bytes.read.fixed` preserves exactly the requested little-endian digits including high zeros. Apply the same width recursively to each natural leaf of a tuple or sequence. | [Nine-byte pairs](../tests/codecs/wide.xlls) |

## Ownership and failure

- Pass a borrowed `%Reader` or `%Writer` by reference. Success advances by exactly one field. A zero-byte field can start at the end of a slice. A position past the end is invalid. A failed read returns `none` and a failed write returns `false`. Both preserve the cursor and final destination. A decoded Boolean false is a present result.
- Supply live slices of the declared length. Empty slices may use null. Decoded byte and packed bit views borrow the input. Keep the underlying storage alive and unchanged while using those views. Packed writes and byte writes support overlapping input and output. `@bits.pack` takes disjoint destination bytes and unpacked `i1` elements and returns a view into the destination.
- For typed sequences and sets, supply disjoint element scratch for reads and byte scratch for writes. Reads return a slice of the initialized slots. Keep both the slots and any referenced input alive. Write scratch must fit the whole encoded field, including a variable count. Its usable capacity is capped by the remaining destination. Scratch contents are unspecified on failure.
- Use non-owning elements. The typed callbacks `%ElementRead(T)` and `%ElementWrite(T)` process one element within the provided cursor. A successful read initializes its slot. Callbacks must not retain slot addresses or rely on external side effects. Provide independent scratch for each active nesting level and bound the work and storage a schema can demand.
- `%Less(T)` must implement a pure strict total order on the schema's ordering keys. For ordinary sets compare the whole element. For dictionaries compare only keys. Two entries with equal keys must compare false in both directions even if their values differ. Comparators run before encoding and must safely handle all submitted elements. The codec rejects duplicates and descending input without sorting.

## Composing a message

The [composite test](../tests/codecs/composite.xlls) uses a tuple containing bare none, an optional integer, a tagged choice, a bounded sequence of bounded blobs and a final octet. For example, `01 34 12 02 80 80 02 02 61 62 00 FE` decodes to a present 4660, choice 2 with natural 128, two rows (`ab` and empty) and trailer 254. Bare none contributes no bytes.

Read on a copy of the reader and commit only after the last validation. Streaming reads leave following bytes available. An exact-message decoder also checks that the trial position equals the frame length before committing. Copying a writer still aliases the destination. Stage a complete composite in disjoint storage or prove that every remaining operation will succeed before the first write.

## Scope and gaps

The examples supply schema-specific tuple, union and dictionary layouts. Protocol layouts beginning with block serialization and Merkle trie storage belong in their domain modules. Wide integers are represented as digits without arithmetic. There is no cleanup path for partially decoded owning elements or automatic nesting budget. A schema needing either must provide that policy before using the generic collection callbacks. The local vectors and composition tests cover these wire rules without establishing full JAM interoperability.
