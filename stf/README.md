<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# State transitions

Import transition modules with `-I rx-stf=stf`. Run focused tests from the root.

```sh
tools/native-xllc test tests/stf -O0
```

Repeat with `-O3`. The repository checks run both levels.

See [Service accounts](ACCOUNTS.md) for footprint and funding and
[Reports](REPORTS.md) for guarantor assignments.

See [Accumulation](ACCUMULATION.md) for report eligibility and ready queues.

## Authorization

Call `@authorization.apply(config, slot, prior, queues, guarantees, slots, storage)`
from `<rx-stf:authorization>` **after accumulation**. Supply the header timeslot,
the prior C(1) pools, posterior C(2) queues and admitted block guarantees.
[Gray Paper v0.8.1](../vendor/graypaper/text/authorization.tex) removes the
leftmost used authorizer on each core, then appends the queue hash at
`slot mod 80` and keeps the newest eight. An absent hash removes nothing.
Reporting separately checks membership, credentials and report validity.
This operation never executes authorizer code.

Borrow one `%AuthPool` per core and a complete `%AuthQueues` value. Pass
const slices of pools and guarantees. Only report core and authorizer
fields are read. Cores must increase strictly and fit the profile.
Supply separate writable slices of at least one pool descriptor and
256 bytes per core, mutually disjoint and disjoint from all inputs.
The result borrows both outputs. Retain them unchanged through use.
Input lifetimes need only cover the call. Invalid counts, widths, ordering,
core indices or insufficient capacity return `none` without modifying
either output. Use the profile constants from `<rx-types:config>`.

See [Recent history](HISTORY.md) for the C(3) transition.

See [Statistics](STATISTICS.md) for C(13) activity accounting.

See [Preimages](PREIMAGES.md) for admission and integration.

See [Assurances](ASSURANCES.md) for available reports and assignment expiry.

See [Signed block transitions](TRANSITION.md) for prior state and ancestry.
