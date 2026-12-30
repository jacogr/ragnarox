<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Offline transition verification

Supply a local [JAM v0.8.1 vector checkout](https://github.com/jam-conformance/jam-test-vectors/tree/3044cc34256adc5fad4699935d04c24a41e7e5cd)
(CC0-1.0). Run the offline suite on master after setup. These checks use
temporary native libraries under `build/` and never fetch vectors.

## Authorization

```sh
python3 -B verification/stf/test_authorization.py
python3 -B verification/stf/authorization.py /path/to/jam-test-vectors
```

The [component verifier](../codec/components.py) authenticates and frames
five cases per profile. Only this adapter projects the STF input prefix
into a slot and guarantee fields. The transition receives prior C(1) and
the supplied posterior C(2). These isolated cases have identical prior
and posterior queues. The runner compares the resulting C(1) to the
supplied bytes, checks all queue bytes after execution and counts the
first matching authorizer per guarantee. Expect five exact pool sets,
five unchanged queue sets and five removals in each profile.

The tiny block path decodes the original signed block and uses its header
slot and guarantee reports directly. Neither path runs authorizer code,
checks signatures or computes accumulation.
