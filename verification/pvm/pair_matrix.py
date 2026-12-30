# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Matched baseline, unfused current and fused interpreter passes on one master runner."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from contextlib import chdir
from pathlib import Path

import bench
import guests
import levels
import linked
from doom_init import POLKAVM

BASE = "7edad9300ee3eb8414bafd52db0f21fc8c11391a"
BASE_PERF = "19a9652e3d32522a00a4ed34e040fcb82b141f93"
ROOT = Path.cwd()
OUT = ROOT / "build/verification/pvm/pairs"
COMPILER = ROOT / "build/xllc"
ARMS = ("baseline", "current", "pairs")
BRIDGES = (("perf", "perf"), ("guest", "guests"))

PAIR_HANDLERS = ("thread.post.byte.dynamic", "thread.post.byte.region",
                 "thread.post.half.dynamic", "thread.post.half.region",
                 "thread.post.word.dynamic", "thread.post.word.region",
                 "thread.post.full.dynamic", "thread.post.full.region",
                 "thread.extract.wl", "thread.extract.wa", "thread.extract.fl", "thread.extract.fa",
                 "thread.address.ww", "thread.address.wf",
                 "thread.address.fw", "thread.address.ff", "thread.indexed.word", "thread.indexed.full")
TRIPLE_HANDLERS = ("thread.scaled.ww", "thread.scaled.wf", "thread.scaled.fw", "thread.scaled.ff")


def width_probe(fused):
    """Classify actual handler entries in a disposable build using the published target."""
    lines = ["define private i64 @probe.width(%Handler %fn) {"]
    # Only the pairs arm contains combined handlers.
    if fused:
        # Keep each target explicit so a removed handler fails the diagnostic build.
        for width, names in ((2, PAIR_HANDLERS), (3, TRIPLE_HANDLERS)):
            # Compare the live handler pointer before any call can patch the slot.
            for name in names:
                lines.append(f"\t&if icmp eq ptr %fn, @{name} {{ &ret {width} }}")
    return "\n".join([*lines, "\t&ret 1", "}", ""])


def replace(path, old, new, count=1):
    """Stop when a source change invalidates a diagnostic insertion point."""
    source = path.read_text()
    # A moved or duplicated hook would silently change the measured boundary.
    if source.count(old) != count:
        raise ValueError(f"{path}: expected {count} occurrences of {old!r}")
    path.write_text(source.replace(old, new))


def drivers(here):
    """Fingerprint the shared timing drivers before applying any probe edits."""
    examples = here / "reference/examples"
    files = [examples / "perf.rs", examples / "guests.rs"]
    files.extend(sorted(path for path in (examples / "guests").rglob("*") if path.is_file()))
    return {str(path.relative_to(examples)): linked.digest(path) for path in files}


def stage(folder, arm, revision):
    """Use immutable interpreter sources and the common locked measurement drivers."""
    folder.mkdir()
    (folder / "build").mkdir()
    (folder / "build/xllc").symlink_to(COMPILER)
    archive = subprocess.check_output(["git", "archive", revision, "pvm", "codecs"])
    subprocess.run(["tar", "-xf", "-"], cwd=folder, input=archive, check=True)
    (folder / "vendor").symlink_to(ROOT / "vendor", target_is_directory=True)
    here = folder / bench.HERE
    shutil.copytree(bench.HERE, here, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy2(bench.HERE.parent / "native_target.py", here.parent)
    # The frozen core exposes gas execution under the original qualified name.
    if arm == "baseline":
        # Only the frozen sources dispatch through a loop. Label their report
        # without altering compiler arguments or either measurement driver.
        replace(here / "bench.py", 'dispatch="musttail"', 'dispatch="shared loop"')
        # Keep the frozen core's intrinsic signatures and module order.
        # Pulling regions into scope earlier changes its generated code.
        (here / "perf.xlls").write_bytes(subprocess.check_output(
            ["git", "show", f"{BASE_PERF}:verification/pvm/perf.xlls"]))
        # Restore both the import and call in each disposable bridge.
        for stem, _ in BRIDGES:
            replace(here / f"{stem}.xlls", "@host.prepared", "@host.prepared.gas", 2)
    (folder / "target").symlink_to(OUT / "target", target_is_directory=True)


def instrument(folder):
    """Modify a disposable copy only after collecting its uninstrumented measurements."""
    path = folder / "pvm/interpreter.xlls"
    entry = "define private i1 @thread.prepare("
    declarations = ("declare void @pair_begin()\ndeclare void @pair_publish()\n"
                    "declare void @pair_dispatch(i64)\n\n")
    frozen = folder.name == "baseline"
    # Count transfers to the prebound load separately from ordinary handler dispatch.
    if folder.name == "pairs":
        declarations += "declare void @pair_load()\n"
        # Keep the counter before the musttail call and its adjacent return.
        load = "\t%result = musttail call i32 %fn(ptr &addr(~t), i32 %load, ptr %hot, ptr %handlers)"
        replace(path, load, "\tcall void @pair_load()\n" + load)
    replace(path, entry, declarations + width_probe(folder.name == "pairs") + entry)
    begin = "\t%header = ~table/used"
    replace(path, begin, "\tcall void @pair_begin()\n" + begin)
    end = "\t~table/used = ~cell"
    replace(path, end, end + "\n\tcall void @pair_publish()")
    fetch = "\t\t%fn = ~t/table/handlers[&(zext i32 ~index to i64)]"
    replace(path, fetch, fetch + "\n\t\tcall void @pair_dispatch(i64 &(@probe.width(%fn)))", 2 if frozen else 1)
    # Checked and direct continuations share the lookup in thread.published.
    if not frozen:
        tail = "\t%fn = load ptr, ptr %slot.ptr"
        replace(path, tail, tail + "\n\tcall void @pair_dispatch(i64 &(@probe.width(%fn)))")
    here = folder / bench.HERE
    # Replay admission and one retained invocation for each input.
    for _, example in BRIDGES:
        source = here / f"reference/examples/{example}.rs"
        limit = "13" if example == "guests" else "calls"
        replace(source, f"for sample in 0..{limit}", "for sample in 0..2")
        # Keep the independent expected state and the original post-call checks.
        if example == "guests":
            replace(source, "for rx in [sample % 2 == 0, sample % 2 != 0]", "for rx in [true]")
            output = 'println!("{engine},{},{sample},{elapsed},{wall}", c.name);'
        else:
            # Synthetic programs use the register and memory oracle from the fixture.
            output = 'println!("{},{},{},{},{}", engine, c.name, sample, cpu, wall);'
        replace(source, output, "report_pair(c.name, sample);")
        with source.open("a") as stream:
            stream.write("\n" + (ROOT / bench.HERE / "pairs/probe.rs").read_text())


def parse(lines, cases):
    """Reject missing cases, unordered invocations and incomplete preparation."""
    # Each input must contribute exactly two records before indexing.
    if len(lines) != 2 * len(cases):
        raise ValueError("incomplete diagnostic stream")
    result = {}
    # Preserve fixture order so a duplicate cannot replace a missing program.
    for i, case in enumerate(cases):
        calls = []
        # Check the cold index and reuse index even when both call counts agree.
        for j in range(2):
            name, sample, dispatches, blocks, ns, pairs, triples, loads = lines[2 * i + j].split(",")
            # Every successful program dispatches at least once.
            if (name, sample) != (case, str(j)) or int(dispatches) <= 0 or int(ns) < 0:
                raise ValueError(f"invalid diagnostic for {case}")
            # Only cold admission should compile new blocks for identical inputs.
            if (j == 0 and int(blocks) <= 0) or (j == 1 and (int(blocks) or int(ns))):
                raise ValueError(f"unexpected block publication for {case}")
            # A single outer call may enter at most one combined handler.
            if min(int(pairs), int(triples)) < 0 or int(pairs) + int(triples) > int(dispatches):
                raise ValueError(f"invalid handler counts for {case}")
            # Each scaled load and a subset of the pairs must enter the load handler.
            if not int(triples) <= int(loads) <= int(pairs) + int(triples):
                raise ValueError(f"invalid load transfers for {case}")
            calls.append(dict(dispatches=int(dispatches), blocks=int(blocks), prepare_ns=int(ns),
                              pairs=int(pairs), triples=int(triples), loads=int(loads)))
        result[case] = calls
    return result


def diagnose(folder, data):
    """Count actual handler calls in a separate cold and first-reuse replay."""
    instrument(folder)
    here = folder / bench.HERE
    target = data.get("target", {}).get("march", "")
    env = dict(os.environ, PVM_FUSION=str(int(folder.name == "pairs")),
               XLLC=str(COMPILER), RX_BENCH_OPT="O3", RX_BENCH_ISA=target,
               CARGO_HOME=str(OUT / "cargo-home"), CARGO_TARGET_DIR=str(OUT / "target"))
    # Select the identical Rust ISA in the isolated diagnostic build.
    if target:
        env["RUSTFLAGS"] = " ".join(bench.rust_flags(data["target"]))
    results = {}
    # Relink both drivers with counters in separate objects after timing.
    for stem, example in BRIDGES:
        obj = folder / f"{stem}-probe.o"
        subprocess.run([here / "bench_compiler.py", "build", here / f"{stem}.xlls",
                        "-I", "rx-pvm=pvm", "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                        "-I", "llvm=vendor/xllc-bindings/bindings/llvm",
                        "-I", "vendor/xllc-bindings/bindings/libc", "--emit=obj", "-O3", "-o", obj],
                       cwd=folder, env=env, check=True)
        args = ["cargo", "build", "--release", "--locked", "--example", example,
                "--manifest-path", here / "reference/Cargo.toml"]
        binary = OUT / "target/release/examples" / example
        command, cwd, group = [binary, "rx"], folder, data
        # The compiled driver also executes the independent reference oracle.
        if example == "guests":
            args.extend(["--features", "polkavm-linker"])
            command, cwd, group = [binary], folder / "guests", data["guests"]
        subprocess.run(args, env=dict(env, PVM_BRIDGE=str(obj)), cwd=folder, check=True)
        lines = subprocess.check_output(command, cwd=cwd, text=True, timeout=3300).splitlines()
        results.update(parse(lines, group["cases"]))
    return results


def equations(folder, stem, target):
    """Distinguish outer dispatch savings from switches inside an ALU handler."""
    flags = linked.flags(target["march"]) if target else []
    scratch = folder / f"inspect-{stem}"
    scratch.mkdir()
    with chdir(folder):
        named = linked.companion(stem, scratch, flags, fusion=folder.name == "pairs")
    # Private symbols come from the same uninstrumented bridge with labels kept.
    # A different text section invalidates all inferred handler sizes.
    if linked.text_section(named, scratch) != linked.text_section(folder / f"{stem}.o", scratch):
        raise ValueError(f"{stem}: generated text differs from measured bridge")
    sizes = linked.symbols(named)
    ir = bench.output(linked.LLVM / "clang", "-O3", *flags, "-S", "-emit-llvm",
                      scratch / "bridge.ll", "-o", "-")
    result = {}
    # Compare all combined handlers with ordinary constant-opcode shift and addition.
    for name in ("thread.left", "thread.add", "thread.sum", *PAIR_HANDLERS, *TRIPLE_HANDLERS):
        symbol = ".L" + name
        # Both controls omit all fusion handlers from the generated object.
        if folder.name != "pairs" and name in PAIR_HANDLERS + TRIPLE_HANDLERS:
            # A leaked handler would invalidate the control's size measurement.
            if symbol in sizes:
                raise ValueError(f"{stem}: unexpected handler {name}")
            continue
        body, = re.findall(r"^define [^\n]*@" + re.escape(name) + r"\([^\n]*\n(.*?)^}", ir, re.M | re.S)
        result[name] = dict(text_bytes=sizes[symbol][1], switches=body.count("switch i8 "),
                            divisions=len(re.findall(r"\b[su](?:div|rem) i\d+", body)))
    return result


def first(folder, revision):
    """Use the ordinary benchmark process and preserve both measured executables."""
    command = [sys.executable, "-c",
               "import sys; sys.path.insert(0, 'verification/pvm'); import bench; from pathlib import Path; "
               "bench.run(Path.cwd(), sys.argv[1])", COMPILER]
    env = dict(os.environ, PVM_FUSION=str(int(folder.name == "pairs")),
               CARGO_TERM_VERBOSE="true", CARGO_TERM_COLOR="never")
    run = subprocess.run(command, cwd=folder, env=env, text=True, stderr=subprocess.PIPE)
    # Surface the full compiler log on failure and discard partial output.
    if run.returncode:
        sys.stderr.write(run.stderr)
        run.check_returncode()
    data = json.loads((folder / "results.json").read_text())
    data["drivers"] = drivers(folder / bench.HERE)
    data["variant"] = folder.name
    data["passes"] = [list(ARMS), list(reversed(ARMS))]
    data["interpreter_revision"] = revision
    data["rustc_flags"] = levels.release(run.stderr, folder, data.get("target"))
    data["size"] = {}
    # The next Cargo build can overwrite both links in the shared target.
    for stem, example in BRIDGES:
        obj = folder / f"{stem}.o"
        binary = folder / example if example == "perf" else folder / "guest-driver"
        shutil.copy2(OUT / "target/release/examples" / example, binary)
        data["size"][stem] = dict(handlers=equations(folder, stem, data.get("target")),
                                  object_text=len(linked.text_section(obj, folder)),
                                  linked_text=len(linked.text_section(binary, folder)),
                                  object_sha256=linked.digest(obj), binary_sha256=linked.digest(binary))
    return data


def mirror(folder, data):
    """Repeat the measured links in reverse variant order, without rebuilding."""
    # Detect driver changes before reusing the measured links.
    if drivers(folder / bench.HERE) != data["drivers"]:
        raise ValueError("changed drivers before second pass")
    # Verify both saved executables before starting the return pass.
    for stem, example in BRIDGES:
        binary = folder / example if example == "perf" else folder / "guest-driver"
        # Changing even one link breaks the matched comparison.
        if linked.digest(binary) != data["size"][stem]["binary_sha256"]:
            raise ValueError(f"{example} changed before second pass")
    cwd = folder / "guests"
    compiled = data["guests"]

    def check_fixtures():
        """Bind both passes to the same generated guest snapshots."""
        # Reject any replacement, including a change during the second series.
        for case in guests.CASES:
            # Each independent process must see the exact snapshot prepared for this arm.
            if linked.digest(cwd / f"{case}.fixture") != compiled["fixtures"][case]:
                raise ValueError(f"{case} changed between passes")

    check_fixtures()
    # Reverse first-engine placement in both groups using the saved links.
    for binary, group, directory in ((folder / "perf", data, None),
                                     (folder / "guest-driver", compiled, cwd)):
        back = bench.series(binary, group["cases"], cwd=directory, reverse=True)
        group["rounds"].extend(back["rounds"])
        group["order"].extend(back["order"])
    check_fixtures()


def validate(arms):
    """Require matching drivers, inputs, CPU, samples and compiler settings."""
    first_pass = arms["baseline"]
    expected_drivers = drivers(bench.HERE)
    keys = ("revision", "arch", "cpu", "os", "run_id", "attempt", "compiler", "cargo",
            "rust", "target", "lock", "polkavm", "fixture", "cases")
    target = bench.target_info(bench.native_isa(first_pass["arch"], "Linux"))
    # Both Linux runners require explicit target evidence.
    if first_pass.get("target") != target or first_pass["arch"] not in ("x86_64", "aarch64"):
        raise ValueError("unexpected architecture or ISA")
    # Check the immutable input even if all variants share the same wrong fixture.
    if first_pass["fixture"] != linked.digest(bench.FIXTURE):
        raise ValueError("unexpected synthetic inputs")
    # The reference dependency graph must match the measured checkout.
    if first_pass["lock"] != linked.digest(bench.HERE / "reference/Cargo.lock"):
        raise ValueError("unexpected lockfile")
    # The fresh first build supplies release evidence for the shared dependency.
    if "polkavm" not in first_pass["rustc_flags"] or first_pass["polkavm"] != POLKAVM:
        raise ValueError("missing pinned release evidence")
    # Bind each report to its intended variant and common measurement conditions.
    for arm in ARMS:
        data = arms[arm]
        expected = BASE if arm == "baseline" else first_pass["revision"]
        # The baseline uses the frozen archive while both current arms use the same revision.
        if data["variant"] != arm or data["interpreter_revision"] != expected or data["dirty"] or data["optimization"] != "O3":
            raise ValueError("unexpected source or optimization")
        # Only the current control and pairs share the same dispatch mechanism.
        if data["dispatch"] != ("shared loop" if arm == "baseline" else "musttail"):
            raise ValueError("unexpected dispatch for interpreter revision")
        # Only the pairs arm should publish combined handlers.
        if data["pvm_fusion"] is not (arm == "pairs"):
            raise ValueError("unexpected fusion setting")
        # Do not combine reports from older execution contracts.
        bench.validate_protocol(data)
        # Cross-run or cross-toolchain results cannot form a matched ratio.
        if any(data.get(k) != first_pass.get(k) for k in keys):
            raise ValueError("different comparison inputs")
        # Only the interpreter sources and fusion selection vary between arms.
        if data["drivers"] != expected_drivers:
            raise ValueError("different measurement drivers")
        compiled = data["guests"]
        # Asset hashes alone cannot detect different generated admission snapshots.
        if compiled["assets"] != {**guests.BLOBS, **guests.DOOM} or compiled["cases"] != guests.CASES:
            raise ValueError("different guest inputs")
        fixtures = compiled["fixtures"]
        # Every case must carry the same SHA256 across all three builds.
        if (set(fixtures) != set(guests.CASES) or fixtures != first_pass["guests"]["fixtures"]
                or any(not re.fullmatch("[0-9a-f]{64}", digest) for digest in fixtures.values())):
            raise ValueError("different guest fixtures")
        # Each case runs in a separate process for each engine in both passes.
        for group in (data, compiled):
            rounds, order = group["rounds"], group["order"]
            n = bench.ROUNDS
            # Validate both halves with the ordinary clock, sample and balance checks.
            bench.validate(dict(cases=group["cases"], rounds=rounds[:n], order=order[:n]))
            # With six alternating rounds, read the return pass backwards for the same validator.
            bench.validate(dict(cases=group["cases"], rounds=rounds[n:][::-1], order=order[n:][::-1]))
    clang, = {v["version"] for d in arms.values() for v in d["bridges"].values()}
    return clang.splitlines()[0]


def summary(arms):
    """Show every call boundary alongside the reference measured in that pass."""
    clang = validate(arms)
    base, current, pairs = (arms[k] for k in ARMS)
    # All variants follow the same program and publish the same blocks.
    cases = base["cases"] + base["guests"]["cases"]
    saved = 0
    # Verify prepared coverage before comparing the two call boundaries.
    for case in cases:
        ordinary, fused = [d["diagnostics"][case] for d in (current, pairs)]
        if len({ordinary[0]["blocks"], fused[0]["blocks"], base["diagnostics"][case][0]["blocks"]}) != 1:
            raise ValueError(f"{case}: different prepared block counts")
        # Pairing can only remove outer calls at either boundary.
        for frozen, a, b in zip(base["diagnostics"][case], ordinary, fused, strict=True):
            # Neither control should ever enter a combined handler.
            if frozen["pairs"] or frozen["triples"] or a["pairs"] or a["triples"]:
                raise ValueError(f"{case}: combined dispatch in unfused control")
            # All measured programs finish without faults.
            if a["dispatches"] - b["dispatches"] != b["pairs"] + 2 * b["triples"]:
                raise ValueError(f"{case}: dispatch savings disagree with handler widths")
            saved += a["dispatches"] - b["dispatches"]
    # Require actual dispatch savings from the default build.
    if not saved:
        raise ValueError("no observed pair dispatch savings")
    lines = [f"## Ragnaröx on {base['arch']}", "", base["cpu"], "",
             f"Baseline `{BASE}`, current and pairs `{current['revision']}`, PolkaVM `{POLKAVM}`.",
             f"{base['compiler']}, {clang}, O3. {base['cargo']}, {base['rust']}, locked release.", ""]
    # Archived runs may lack target metadata.
    if "target" in base:
        lines.extend([bench.target_label(base["target"]), ""])
    lines.extend(["The historical baseline uses a shared loop. Only current and pairs isolate fusion with musttail dispatch.",
                  "Pass order is baseline, current, pairs, pairs, current, baseline. Only pairs uses `-Dpvm_fusion`.",
                  "Each case has 12 processes per engine per variant. The second pass reverses engine order.",
                  "Each process contributes its first call, fresh admission on call 2 and the median of calls 5–14 for reuse.",
                  "Times are median elapsed microseconds. P/C divides pairs by current.",
                  "Each PolkaVM column belongs to the preceding Ragnaröx variant.", "",
                  "| Bridge | Variant | Object text bytes | Linked text bytes |",
                  "|---|---|---:|---:|"])
    # Group variants by bridge to expose changes in generated text.
    for stem, _ in BRIDGES:
        for arm in ARMS:
            size = arms[arm]["size"][stem]
            lines.append(f"| {stem} | {arm} | {size['object_text']} | {size['linked_text']} |")
    lines.extend(["", "Static handler bytes and optimized IR operations. Switch sites and division or",
                  "remainder sites include untaken paths. Dispatch counts exclude internal load transfers.", "",
                  "| Bridge | Variant | Handler | Bytes | i8 switches | Div/rem sites |",
                  "|---|---|---|---:|---:|---:|"])
    # Separate internal equation selection from the outer dispatch counts.
    for stem, _ in BRIDGES:
        for arm in ARMS:
            # Show only the handlers present in this object.
            for name, info in arms[arm]["size"][stem]["handlers"].items():
                lines.append(f"| {stem} | {arm} | {name} | {info['text_bytes']} | "
                             f"{info['switches']} | {info['divisions']} |")
    # Keep synthetic and compiled workloads in independent tables.
    for title, groups in (("Synthetic", [base, current, pairs]),
                          ("Compiled", [a["guests"] for a in (base, current, pairs)])):
        lines.extend(["", f"### {title}", "",
                      "| Case | Window | Baseline | PolkaVM | Current | PolkaVM | Pairs | PolkaVM | P/C |",
                      "|---|---|---:|---:|---:|---:|---:|---:|---:|"])
        # Preserve the fixture order across all three windows.
        for case in groups[0]["cases"]:
            # Exclude both warmups from the reuse median.
            for name, window in bench.WINDOWS:
                times = [bench.elapsed(g, e, case, window) for g in groups for e in ("rx", "polkavm")]
                row = [case, name, *(f"{v/1000:.3f}" for v in times), f"{times[4]/times[2]:.3f}×"]
                lines.append("| " + " | ".join(row) + " |")
        lines.extend(["", "Separate checked replay. Block counts, preparation and dispatches follow baseline / current / pairs.",
                      "Preparation is summed elapsed µs inside cold block preparation including timer overhead.",
                      "Hits show two-slot / three-slot entries. Loads count their internal load transfers.",
                      "Saved calls compare current with pairs and include debits and retries in both totals.", "",
                      "| Case | Cold blocks | Cold preparation | Cold dispatches | Hits | Loads | Saved |"
                      " First reuse dispatches | Hits | Loads | Saved |",
                      "|---|---|---|---|---|---:|---:|---|---|---:|---:|"])
        # Match the replay rows to the same order as the timing rows.
        for case in groups[0]["cases"]:
            visits = [arm["diagnostics"][case] for arm in (base, current, pairs)]
            fields = [case, " / ".join(str(v[0]["blocks"]) for v in visits),
                      " / ".join(f"{v[0]['prepare_ns']/1000:.3f}" for v in visits)]
            # Report cold retries separately from the retained dispatch path.
            for j in (0, 1):
                calls = [v[j]["dispatches"] for v in visits]
                hits = visits[2][j]
                fields.extend([" / ".join(map(str, calls)), f"{hits['pairs']} / {hits['triples']}",
                               str(hits["loads"]), str(calls[1] - calls[2])])
            lines.append("| " + " | ".join(fields) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Collect all timings before adding diagnostics to the temporary sources."""
    revision = bench.output("git", "rev-parse", "HEAD")
    subprocess.run(["git", "merge-base", "--is-ancestor", BASE, revision], check=True)
    # Only the shared measurement drivers may differ from the frozen reference.
    subprocess.run(["git", "diff", "--exit-code", "--quiet", BASE, revision, "--",
                    "vendor", "verification/pvm/reference",
                    ":(exclude)verification/pvm/reference/examples/perf.rs",
                    ":(exclude)verification/pvm/reference/examples/guests.rs",
                    ":(exclude)verification/pvm/reference/examples/guests/**"], check=True)
    # The timing and probe builds must receive exactly the same Rust target.
    if os.getenv("RUSTFLAGS") or "CARGO_ENCODED_RUSTFLAGS" in os.environ:
        raise ValueError("unexpected external Rust flags")
    OUT.mkdir(parents=True)
    (OUT / "target").mkdir()
    arms = {}
    # Measure the frozen source, default build and opt-in build in order.
    for arm in ARMS:
        commit = BASE if arm == "baseline" else revision
        folder = OUT / arm
        stage(folder, arm, commit)
        # Reuse the first verified inputs and let the driver recheck their hashes.
        if arms:
            shutil.copytree(OUT / "baseline/guests", folder / "guests")
        arms[arm] = first(folder, commit)
    # Mirror the run order to balance position across the two passes.
    for arm in reversed(ARMS):
        mirror(OUT / arm, arms[arm])
    validate(arms)
    # Probe only after every uninstrumented link has completed both passes.
    for arm in ARMS:
        data = arms[arm]
        data["diagnostics"] = diagnose(OUT / arm, data)
        (OUT / arm / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    (OUT / "summary.md").write_text(summary(arms))


# Importing report helpers must never start the matrix.
if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    main()
