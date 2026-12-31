<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Repository workflow

- Use `master` as the default branch and the base for pull requests.
- Use Conventional Commits for every commit subject and pull request title. Use `type: description` or `type(scope): description`, for example `docs: define repository workflow`.
- After the initial commit, make all changes on a separate branch and submit them through a pull request. Never push directly to `master`.
- Work only in your assigned folders. Use the assigned checkout as your working repository; do not substitute a temporary checkout or an unassigned worktree. Keep build output, scratch files, logs, and current delivery records in that checkout's `build/` directory.

## PVM comparisons

Use the implementation names Ragnaröx and PolkaVM in documentation, issues,
pull requests and reports. Describe performance differences with workload
names, timings and ratios. Use the Gray Paper to resolve differences in behavior.

Preserve 7edad93 as the historical unfused baseline. Keep normal builds,
checks, verification and measurements unfused. Use `PVM_FUSION=1` to opt
into `-Dpvm_fusion` for scaled loads, address calculations, indexed loads,
bit extraction and post-increment stores. Keep the matcher and combined
handlers behind that define. Reserve `-Dpvm_fusion_*` for experiments.
The pair matrix enables fusion only in its pairs arm. The post-rw
comparison enables it on both arms.
Keep general register pairs and workload-specific rules out of the default.
Use the #191 census and compare both builds against checked execution.
Gate each step on differential checks and independent
review. The #85 timing goal remains open for cold and reused calls on both
ARM64 and x86-64.

## Import roots

Use `rx-<component>` for Ragnaröx modules, for example `-I rx-codecs=codecs`
and `&import <rx-pvm:frame> { %Frame }`. Keep directory and symbol names
unprefixed. Use `<lib:…>` for upstream xllc-lib.

After `make setup`, run `build/xllc` directly for focused work. The
root `xllc.jsonc` supplies the imports used by Make. Add new project
roots there. A named `-I` overrides just that name. For a fully isolated
root list, pass `--no-config` with explicit imports. Report missing roots
or inspection gaps with the command and diagnostic.

The project sets Linux CPU defaults for both direct and wrapped commands.
Use `tools/native-xllc` to reproduce Make's optional `PVM_FUSION` setting.

```sh
build/xllc inspect stf/history.xlls --symbol @history.apply
build/xllc inspect stf/history.xlls --refs @history.finish
build/xllc check stf/history.xlls
build/xllc expand stf/history.xlls --function @history.apply
tools/native-xllc test tests/stf/history.xlls -O3
```

## Copyright headers

- Apply these notices when creating or editing a project file. Leave unrelated files unchanged.
- Start xllc source and fixtures with a copyright header
  `; Copyright (c) 2026, 2027 ragnarox contributors` and
  `; SPDX-License-Identifier: MIT OR Apache-2.0`, in that order.
- Start other checked-in files with the same notices in their own comment syntax.
- Keep a shebang on the first line when present. Preserve the archived license texts verbatim.

## Test scope

Keep `make check` and `tests/pvm/` fast and deterministic with focused edge cases
and small fixed examples. Keep fuzzing, full conformance, broad differential
comparisons, heavyweight reference builds and benchmarks outside the recursively
discovered `tests/` tree. Run those separately on `master` (see #36).
