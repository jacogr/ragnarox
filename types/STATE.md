<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# State serialization

[Gray Paper v0.8.1](../vendor/graypaper/text/merklization.tex) defines three
forms of `C`. Import `<rx-types:statekey>` with the hash and codec import
roots. Each constructor overwrites all 31 bytes of a caller-owned
`%StateKey`. Keys do not depend on trie storage or value encoding.

| Constructor | Layout |
| --- | --- |
| `@state.key.component(i, out)` | One chapter byte followed by 30 zeros. |
| `@state.key.service(i, service, out)` | Chapter byte followed by the little-endian service bytes at offsets 1, 3, 5 and 7. Other bytes are zero. Chapter 255 addresses an account. |
| `@state.key.record(service, input, out)` | Service bytes at offsets 0, 2, 4 and 6. Fill the remaining positions in order with the first 27 bytes of Blake2b-256 of the entire input. |

Supply a `%ServiceId` and, for inner records, a borrowed `%Bytes` containing
the complete preimage. Prefix a storage key with the four little-endian
bytes of 2³² − 1. Prefix a preimage hash with 2³² − 2 for a preimage
record or with the requested length for a request record. The constructor
adds no prefix. The input need only live through the call.

Key construction alone says nothing about presence. A serialized mapping
omits absent records and retains present records with zero-length values.
