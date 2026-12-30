<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline auditing

Use `<rx-audit:candidates>` for [audit selection](../vendor/graypaper/text/auditing.tex).
Give each accepted block independent storage, including competing blocks at the same slot.

Call `@audit.candidates(cfg, validators, prior, available, slots, scratch)` with
the **prior** active validator count, all configured prior C(10) assignments
and the exact ascending `available` output from `@assurances.resolve`. The
caller establishes completeness and block acceptance. Matching uses the
BLAKE2b-256 hash of each canonical report. Neither post-transition
assignments nor the new epoch size determine the selection.

Reserve one `%Candidate` per active core and a disjoint disposable byte
slice large enough for the largest report. A failed call can change both
buffers. A successful result borrows only the slots. Read a hash only when
`present` is set. Keep the report data separately for replay.

`@audit.draw(q, seed)` is the pure [shuffle](../vendor/graypaper/text/utilities.tex)
step for a verified initial audit VRF output. It does not authenticate
the seed. It takes the first ten draws (or all cores if fewer), then
discards holes. Only the first `count` core indices in the result are live.
The order is draw order, before announcement set encoding.

Run `tools/native-xllc test tests/audit/candidates.xlls -O0` and repeat
at `-O3`. Independent Python checks used `hashlib.blake2b` with a 32-byte
digest over a zero seed and four-byte little-endian group counter. Each
little-endian word selects a position modulo the remaining pool size.
Replace that position with the tail and pop the tail.
