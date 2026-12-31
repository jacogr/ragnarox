<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# BEEFY commitments

1. [Replay every finalized import](IMPORTS.md) and check its posterior below.
2. [Reserve and recover external signatures](SIGNING.md) with the
   [pinned verifier](../lib/crypto/bls/README.md).
3. For optional aggregation, [authenticate enrollment](ENROLLMENT.md)
   and [verify signer coverage](AGGREGATES.md).
4. [Publish or receive evidence](EVIDENCE.md) using the reverified
   local association.

## Posterior inputs

`@beefy.posterior` decodes one accepted non-genesis block. Its caller must
independently establish membership in the reverified finalized segment
before signing or accepting evidence. A jump in finality requires one
posterior per newly finalized ancestor, in chain order. Decoding a valid
fork snapshot alone gives no authority to sign.

The [BEEFY equation](https://github.com/gavofyork/graypaper/blob/b7044addaf48a09f235531f6188c5e7418bed410/text/beefy.tex#L4-L10)
uses the last recent history entry. We interpret that as the record
[appended for this imported block](https://github.com/gavofyork/graypaper/blob/b7044addaf48a09f235531f6188c5e7418bed410/text/recent_history.tex#L34-L48)
in posterior C(3). Its state field is still zero until the next block
corrects it. The decoder compares the whole map root with the accepted
posterior root, rehashes the sealed header, checks its slot and identity
against that last record and recomputes the Keccak superpeak from the
updated belt. Active keys come from posterior C(8) even when GRANDPA
retains its previous Ed25519 assignment.

The message is exactly 41 bytes. Following the [ASCII convention](https://github.com/gavofyork/graypaper/blob/b7044addaf48a09f235531f6188c5e7418bed410/text/notation.tex#L147),
the prefix is `6a616d5f6265656679` (jam_beefy) followed by the raw
32-byte superpeak. No dollar byte, terminator or extra hash is included.
Equal superpeaks yield identical messages. Genesis, block, roster and
position are local associations outside the signed bytes. The decoder
provides no BLS key validation or enrollment.

Supply disjoint map scratch, recent record and peak slots and active
validator descriptors. On success the message is copied. The target
borrows the chain, and the validators borrow their descriptor arena and
posterior bytes. Keep all three immutable until consumption. Discard
scratch and any previous borrowed views before retrying a failed decode.

Run `tools/native-xllc test tests/beefy -O0` and repeat with `-O3`.
The two-peak fixture uses OpenSSL Keccak-256 of ASCII `peak` followed by
octets 0 through 63 in ascending order.
