<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local storage

[Record encoding](record.xlls) is a local format. It takes the original
accepted block and the full posterior state resulting from the signed
transition. Only a trusted genesis may supply a bare signed header with
no sealer or accumulated reports. The caller must validate the seal,
extrinsic, ancestry and transition before storage. A checksum detects
accidental damage. It cannot authenticate an untrusted database.

`%StoredBlock.target` is the [chain target](../chain/history.xlls).
The signed header includes its seal. Its state field is the **parent's**
root. The target root is the **posterior** root computed from this
record's complete map. That map becomes the prior for a child. A
`%Snapshot` supplies the selected block and signed headers in descending
ancestry order beginning with that block.

## RXB1

Fields occur in the following order. Fixed integers are little-endian.
Variable byte strings use the [natural length encoding](../codecs/natural.xlls).

| Field | Encoding |
| --- | --- |
| Magic | Four ASCII bytes `RXB1` |
| Profile | Core count and epoch length, each u32 |
| Identity | 32-byte signed header hash, 32-byte posterior trie root |
| Block | Variable original wire bytes including extrinsic, or genesis header |
| Sealer | Variable verified fallback key or winning ticket, empty for genesis |
| Accumulation | Variable concatenated 32-byte hashes of reports actually accumulated |
| State | u64 count followed by 31-byte key and variable value for each entry |
| Checksum | BLAKE2b-256 of every preceding byte |

`@record.encode` accepts unordered state. It validates the lexicographic
permutation produced by MSB-first trie partitioning before using it.
`@record.decode` requires strict key order, recomputes the signed header
hash and trie root and rejects trailing data. Both take one trie entry
and one scratch index per state row in `%MapSpace`. Decoding also needs
one state slot per row. Use disjoint input, output and scratch. Discard
output on failure. Decoded slices borrow the input and state slots.

Run `tools/native-xllc test tests/storage/record.xlls -O0` and repeat
at `-O3` for Tiny and Full structural round trips and damaged records.
