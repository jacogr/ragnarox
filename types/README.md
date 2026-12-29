<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# JAM wire fields

Import the types and operations you need from `<rx-types:primitive>`.
The [Gray Paper v0.8.1 serialization rules](https://github.com/gavofyork/graypaper/blob/v0.8.1/text/serialization.tex)
specify the encoding in each enclosing object.

| Type | Operations | Field and validation |
| --- | --- | --- |
| `%Hash` | `@hash.read`, `@hash.write` | Exactly 32 octets in order, without a prefix. Any contents are valid. |
| `%TimeSlot` | `@slot.read`, `@slot.write` | Header time slot, unsigned four-byte little-endian integer. |
| `%ServiceId` | `@service.read`, `@service.write` | Work item service index, unsigned four-byte little-endian integer. |
| `%CoreIndex` | `@report.core.read`, `@report.core.write` | Work report core, canonical general natural strictly below the supplied core count. |

Pass a reader or writer first, then the configured core count for work
report cores, then the typed value for writes. The count is an unsigned
64-bit argument. Zero admits no cores. Other uses of a core index may
specify a different encoding. Numeric results own their `value`. Checking
time progression, account existence and core assignments belongs to callers.

The caller supplies live buffers. A hash's `bytes` view borrows the input.
Keep the source alive and unchanged while using the view. Writes check
the view length and allow overlap. No hash implementation is required.
Success consumes one field and leaves trailing bytes available. A failed
read returns `none` and a failed write returns `false`. Both preserve
the cursor and all destination bytes.

Run the standalone examples from the repository root after `make setup`.

```sh
tools/native-xllc test tests/types -I rx-types=types -I rx-codecs=codecs \
  -I lib=vendor/xllc-lib/lib -I llvm=vendor/xllc-bindings/bindings/llvm \
  -I vendor/xllc-bindings/bindings/libc -O3
```
