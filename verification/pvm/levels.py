# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare two complete passes on one runner with a shared release build."""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import bench

OUT = Path("build/verification/pvm/levels")
LEVELS = ("O2", "O3")


def release(log, folder, target):
    """Keep only the relevant locked Cargo release options and check each relink."""
    flags = {}
    for line in log.splitlines():
        # Cargo's verbose output includes the actual rustc command for each fresh build.
        if not line.strip().startswith("Running `") or "rustc --crate-name " not in line:
            continue
        args = shlex.split(line.split("`", 1)[1].rstrip("`"))
        crate = args[args.index("--crate-name") + 1]
        # Ignore unrelated dependencies and build scripts.
        if crate not in ("polkavm", "perf", "guests"):
            continue
        level, = [arg for arg in args if arg.startswith("opt-level=")]
        # A profile override would change the reference configuration.
        if level != "opt-level=3":
            raise ValueError(f"unexpected release level for {crate}: {level}")
        # Both examples must link this pass's objects even with warm Cargo dependencies.
        if crate != "polkavm":
            obj = folder.resolve() / ("guest.o" if crate == "guests" else "perf.o")
            # A stale link could silently measure the previous level twice.
            if f"link-arg={obj}" not in args:
                raise ValueError(f"wrong bridge for {crate}")
        flags[crate] = "-C " + level
        # Verify the CPU and any explicit extensions on every fresh crate.
        if target:
            options = bench.rust_flags(target)
            # Cargo separates -C from its argument in the effective command.
            if [x for x in args if x.startswith(("target-cpu=", "target-feature="))] != options[1::2]:
                raise ValueError(f"unexpected CPU flags for {crate}")
            flags[crate] += " " + " ".join(options)
    # Each pass requires fresh evidence for both examples.
    if not {"perf", "guests"} <= flags.keys():
        raise ValueError("missing release example builds")
    return flags


def measure(level, target):
    """Use distinct object paths to trigger the locked build script on every pass."""
    folder = OUT / level
    folder.mkdir()
    (folder / "target").symlink_to(target.resolve(), target_is_directory=True)
    print(f"Benchmark pass at -{level}", flush=True)
    run = subprocess.run([sys.executable, __file__, level], text=True, stderr=subprocess.PIPE,
                         env=dict(os.environ, CARGO_TERM_VERBOSE="true", CARGO_TERM_COLOR="never"))
    # Keep verbose dependency logs out of the artifact.
    if run.returncode:
        sys.stderr.write(run.stderr)
        run.check_returncode()
    report = folder / "results.json"
    data = json.loads(report.read_text())
    data["rustc_flags"] = release(run.stderr, folder, data.get("target"))
    report.write_text(json.dumps(data, indent=2) + "\n")
    return data


def comparison(a, b):
    """Report each case separately using the ordinary timing windows."""
    keys = ("revision", "pvm_fusion", "dispatch", "arch", "cpu", "compiler", "cargo", "rust", "lock", "polkavm", "fixture", "cases", "windows")
    # Compare only the same toolchain, inputs and report schema.
    for data in (a, b):
        bench.validate_protocol(data)
    if (a["optimization"], b["optimization"]) != LEVELS:
        raise ValueError("unexpected schema or level")
    # Both passes must use the same lockfile, fixtures and runner.
    if any(a[k] != b[k] for k in keys) or any(
            a["guests"][k] != b["guests"][k] for k in ("assets", "fixtures", "warmup_ticks")):
        raise ValueError("different comparison inputs")
    # Do not compare a historical implicit target to a newly selected one.
    if a.get("target") != b.get("target"):
        raise ValueError("different compiler targets")
    clang, = {v["version"] for d in (a, b) for v in d["bridges"].values()}
    # The second pass can reuse the first pass’s locked dependency.
    if "polkavm" not in a["rustc_flags"]:
        raise ValueError("missing fresh PolkaVM release build")
    if a["dispatch"] != "musttail":
        raise ValueError("unexpected dispatch")
    lines = [f"## Ragnaröx with musttail dispatch on {a['arch']} at `{a['revision']}`", "",
             f"{a['compiler']}, {clang.splitlines()[0]}", "",
             f"{a['cargo']}, {a['rust']}, locked release `-C opt-level=3` for PolkaVM and both examples.",
             "", "Elapsed microseconds in run order. Ratios divide O3 by O2.", ""]
    headers = ["Case"]
    for label, _ in bench.WINDOWS:
        headers.extend([f"{label} O2", f"{label} O3", "O3/O2"])
    lines.extend(["| " + " | ".join(headers) + " |", "|---|" + "---:|" * (len(headers) - 1)])
    # Older result pairs keep their original unlabeled target.
    if "target" in a:
        lines.insert(2, bench.target_label(a["target"]))
    for first, second in ((a, b), (a["guests"], b["guests"])):
        # Refuse a partial report even if the overlap looks plausible.
        bench.validate(first)
        bench.validate(second)
        if first["cases"] != second["cases"]:
            raise ValueError("different or missing workloads")
        for case in first["cases"]:
            cells = [case]
            for _, window in bench.WINDOWS:
                x, y = [bench.elapsed(d, "rx", case, window) for d in (first, second)]
                cells.extend([f"{x / 1000:.3f}", f"{y / 1000:.3f}", f"{y / x:.3f}×"])
            lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    # Only the two fixed child passes can select an optimization level.
    if len(sys.argv) == 2 and sys.argv[1] in LEVELS:
        out = OUT / sys.argv[1]
        bench.run(out, "build/xllc", optimization=sys.argv[1])
    # A fresh target ensures Cargo prints the actual PolkaVM compile flags.
    elif len(sys.argv) == 1:
        target = OUT / "target"
        target.mkdir(parents=True)
        text = comparison(*(measure(level, target) for level in LEVELS))
        (OUT / "summary.md").write_text(text)
    # The manual workflow has no configurable inputs.
    else:
        raise SystemExit("unexpected comparison arguments")
