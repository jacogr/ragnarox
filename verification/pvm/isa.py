# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare three explicit x86-64 targets in complete, independent builds."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

import bench
import linked
from bench_compiler import LEVELS, flags

OUT = Path("build/verification/pvm/isa")
CLANG = linked.LLVM / "clang"


def codegen_options(args):
    """Retain every occurrence of the checked rustc options regardless of spelling."""
    options = []
    tokens = iter(args)
    # Consume separate values once and normalize attached short and long options.
    for token in tokens:
        # Rust's optimization shorthand selects level two.
        if token == "-O":
            options.append("opt-level=2")
            continue
        # Both rustc option names accept the next argument as their value.
        if token in ("-C", "--codegen"):
            value = next(tokens)
        # A compact override can follow Cargo's ordinary split flags.
        elif token.startswith(("-C", "--codegen=")):
            value = token.removeprefix("-C").removeprefix("--codegen=").removeprefix("=")
        else:
            continue
        key, _, setting = value.partition("=")
        key = key.replace("_", "-")
        # Count duplicates even when they request the same target.
        if key in ("opt-level", "target-cpu", "target-feature"):
            options.append(f"{key}={setting}")
    return sorted(options)


def release(log, folder):
    """Match both actual example links to the fresh release library and bridge objects."""
    commands = {}
    # Read each fresh invocation without keeping unrelated build logs.
    for line in log.splitlines():
        # Only Cargo's verbose compiler invocations carry effective codegen flags.
        if not line.strip().startswith("Running `") or "rustc --crate-name " not in line:
            continue
        args = shlex.split(line.split("`", 1)[1].rstrip("`"))
        crate = args[args.index("--crate-name") + 1]
        # Omit unrelated dependency commands from public evidence.
        if crate not in ("polkavm", "perf", "guests"):
            continue
        codegen = codegen_options(args)
        # Reject overrides and ambiguous builds of any measured component.
        if crate in commands or codegen != ["opt-level=3", f"target-cpu={folder.name}"]:
            raise ValueError(f"{crate}: unexpected release options {codegen}")
        commands[crate] = args
    lib = commands["polkavm"]
    suffix, = [a.split("=", 1)[1] for a in lib if a.startswith("extra-filename=")]
    rlib = Path(lib[lib.index("--out-dir") + 1]) / f"libpolkavm{suffix}.rlib"
    # Both examples must use this target directory's interpreter and the right bridge.
    for example, obj in (("perf", "perf.o"), ("guests", "guest.o")):
        args = commands[example]
        # The same crate name alone cannot identify the measured library.
        if (f"polkavm={rlib}" not in args or f"link-arg={folder.resolve() / obj}" not in args
                or not rlib.is_relative_to(folder.resolve() / "target")):
            raise ValueError(f"{example}: unexpected release inputs")
    return dict(argv=commands, rlib_sha256=linked.digest(rlib))


def notes(path):
    """Keep the original ELF notes even when no ISA requirement is declared."""
    return dict(path=str(path), sha256=linked.digest(path), notes=bench.output("readelf", "-n", path))


def evidence(folder):
    """Check the selected instruction set in both engines in each final ELF."""
    level = folder.name
    files = {"xllc": notes(linked.COMPILER)}
    # Startup files can carry stronger ISA requirements than the requested target.
    for name in ("Scrt1.o", "crtbeginS.o"):
        path = bench.output(CLANG, *flags(level), "-print-file-name=" + name)
        files[name] = notes(Path(path))
    builds = {}
    # Reuse the private-symbol matching checks on each measured link.
    for example, source in (("perf", "perf"), ("guests", "guest")):
        binary = folder / "target/release/examples" / example
        files[example] = notes(binary)
        files[source + ".o"] = notes(folder / (source + ".o"))
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            scratch = Path(temp)
            report = linked.inspect(folder, example, scratch, scratch, flags(level))
        # Check both sides of each feature transition, including absence at baseline.
        instructions = {}
        for op, mnemonic, expected in (("pop64", "popcntq", level != "x86-64"),
                                       ("leading64", "lzcntq", level == "x86-64-v3")):
            # Limit evidence to the exact handlers, excluding unrelated library code.
            for name in ("thread." + op, "polkavm::interpreter::raw_handlers::" + linked.PAIRS[op] + "::<false>"):
                entry = report["paths"][name]
                start = int(entry["address"], 16)
                asm = bench.output(linked.LLVM / "llvm-objdump", "-d", "-C", f"--start-address={start}",
                                   f"--stop-address={start + entry['size']}", binary)
                # A target flag alone cannot establish that the expected lowering occurred.
                if bool(re.search(rf"\b{mnemonic}\b", asm)) != expected:
                    raise ValueError(f"{binary} {name}: unexpected {mnemonic} evidence")
                instructions[name] = asm
        report["instructions"] = instructions
        report["compiler"] = json.loads((folder / f"{source}.json").read_text())
        builds[example] = report
    return dict(elf=files, builds=builds)


def measure(level, support):
    """Give each level a new Cargo target tree and the same locked benchmark driver."""
    folder = OUT / level
    folder.mkdir()
    # The companion and linked inspection require the shared dispatch loop.
    env = dict(os.environ, PVM_TAIL="0", CLANG=str(CLANG),
               CARGO_TERM_VERBOSE="true", CARGO_TERM_COLOR="never")
    print(f"Benchmark pass at {level}", flush=True)
    run = subprocess.run([sys.executable, __file__, level], text=True, stderr=subprocess.PIPE, env=env)
    # Preserve diagnostic output on failure without publishing full dependency logs.
    if run.returncode:
        sys.stderr.write(run.stderr)
        run.check_returncode()
    report = folder / "results.json"
    data = json.loads(report.read_text())
    data.update(isa=level, support=support, release=release(run.stderr, folder), **evidence(folder))
    report.write_text(json.dumps(data, indent=2) + "\n")
    return data


def comparison(passes):
    """Report each engine against its own baseline and its paired measurement."""
    baseline = passes[0]
    keys = ("revision", "pvm_fusion", "arch", "os", "cpu", "support", "run_id", "attempt", "compiler",
            "rust", "cargo", "lock", "polkavm", "fixture", "cases")
    # Require the fixed sequence and one compiler for every measured bridge.
    if tuple(d["isa"] for d in passes) != LEVELS:
        raise ValueError("unexpected ISA sequence")
    clang, = {b["compiler"]["version"] for d in passes for b in d["builds"].values()}
    # Compare the three complete runs on the same host.
    for data in passes:
        # Keep all input, memory restoration and timing windows comparable.
        if (data["dirty"] or data["pvm_tail"] is not False or data["arch"] != "x86_64" or data["os"] != "Linux"
                or data["schema"] != bench.SCHEMA or any(data[k] != baseline[k] for k in keys)
                or any(data["guests"][k] != baseline["guests"][k] for k in ("cases", "assets", "warmup_ticks"))):
            raise ValueError("inconsistent benchmark inputs")
        # Reject partial process and sample sets before taking medians.
        for group, count in ((data, bench.ROUNDS), (data["guests"], 1)):
            # One missing sample changes the median window.
            if (len(group["cases"]) != 11 or len(set(group["cases"])) != 11 or len(group["rounds"]) != count
                    or any(len(r[e][c]) != 13 for r in group["rounds"]
                           for e in ("rx", "polkavm") for c in group["cases"])):
                raise ValueError("incomplete measurements")
    lines = [f"## ISA comparison with shared dispatch at `{baseline['revision']}`", "",
             f"{baseline['cpu']}, {baseline['compiler']}, {clang.splitlines()[0]}, {baseline['rust']}.",
             "", "Sequential runs in table order. Times in microseconds. Each baseline column divides",
             "the current time by that engine’s x86-64 time. The final ratio compares the same target.",
             "", "ISA labels describe code generation only. The toolchain, startup objects and linked",
             "executables may require newer CPUs. See the ELF notes in each results.json.", ""]
    # Historical ISA reports used O2 and omitted the optimization field.
    optimization, = {d.get("optimization") for d in passes}
    # Leave historical summaries unchanged when replaying their raw samples.
    if optimization:
        lines.insert(2, f"Ragnaröx `-{optimization}`, PolkaVM locked release.")
    # Surface stronger ELF requirements without excluding any measured target.
    for data in passes:
        # Report requirements separately for tools, startup files, bridges and executables.
        for name, file in data["elf"].items():
            # The complete unfiltered notes stay in the machine-readable results.
            for line in file["notes"].splitlines():
                # Only explicit ISA requirements belong in the short summary.
                if "x86 ISA needed" in line:
                    lines.append(f"- {data['isa']} `{name}` — {line.strip()}")
    # Show each cold and reused comparison without combining unrelated workloads.
    for label, window in (("Cold", slice(0, 1)), ("Reused", slice(3, 13))):
        lines.extend(["", "### " + label, "",
                      "| Case | Target | Ragnaröx | RX/base | PolkaVM | PolkaVM/base | RX/PolkaVM |",
                      "|---|---|---:|---:|---:|---:|---:|"])
        # Keep the synthetic and compiled process counts separate.
        for groups in (passes, [d["guests"] for d in passes]):
            # Compare each workload against its own first pass.
            for case in groups[0]["cases"]:
                pairs = [[bench.elapsed(g, e, case, window) for e in ("rx", "polkavm")] for g in groups]
                x0, y0 = pairs[0]
                # Compute ratios before rounding the displayed times.
                for level, (x, y) in zip(LEVELS, pairs):
                    lines.append(f"| {case} | {level} | {x/1000:.3f} | {x/x0:.3f}× | "
                                 f"{y/1000:.3f} | {y/y0:.3f}× | {x/y:.3f}× |")
    return "\n".join(lines) + "\n"


def main():
    """Require the Linux loader to confirm usable v3 before running any target."""
    loader = bench.output("/lib64/ld-linux-x86-64.so.2", "--help")
    support = [s.strip() for s in loader.splitlines() if s.strip().startswith("x86-64-v")]
    # The loader checks OS support for vector state as well as processor features.
    if "x86-64-v3 (supported, searched)" not in support:
        raise RuntimeError(f"runner lacks confirmed x86-64-v3 support: {support}")
    subprocess.run(["make", "setup"], check=True)
    OUT.mkdir(parents=True)
    passes = [measure(level, support) for level in LEVELS]
    (OUT / "summary.md").write_text(comparison(passes))


# The workflow accepts no arbitrary target or compiler arguments.
if __name__ == "__main__":
    # Each child uses the ordinary checked driver in its own directory.
    if len(sys.argv) == 2 and sys.argv[1] in LEVELS:
        folder = OUT / sys.argv[1]
        bench.run(folder, "build/xllc", isa=sys.argv[1])
    # Only the parent can create the comparison and its summary.
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("unexpected ISA arguments")
