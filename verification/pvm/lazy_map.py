# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare PVM preparation and dispatch options in matched fresh processes."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path

import bench
import guests
from bench_compiler import FUSION, flags
from doom_init import POLKAVM

# Only offer builds that differ from the current interpreter.
ACTIVE = ("map", "branch", "gas", "direct-next", "post-rw", "dispatch-bases", "dynamic-tail")
BEFORE_BASES = "a2afb12880307a75a6662924d4947e700f3260f0"
BEFORE_HASH = "abc7b9575fb73818d079a78d672805869d60dca6daec3fef24846f90122b1425"
# Keep the original flags for validating reports from earlier revisions.
# Insertion order sets the control first for fixture generation and ratios.
DIRECTIONAL = "-Dpvm_directional"
LAZY_BRANCH = "-Dpvm_lazy_branch"
# Retain the measured pointer comparison when the current interpreter changes.
BASES_REVISION = "4f82d7ffa962508bb21fe3e1e9cf79f56af13496"
BASES_HASH = "fc8a32ff5f97b6510db66d9550aa3bb7ce157a4774ffc708d9e8953c5beb1d9d"
EXPERIMENTS = {
    "dynamic-tail": ("dynamic memory tail dispatch", {
        "default": (), "dynamic-tail": ("-Dpvm_dynamic_tail",),
    }),
    "dispatch-bases": ("dispatch pointers", {"previous": (), "default": ()}),
    "map": ("offset maps", {"default": (), "lazy": ("-Dpvm_lazy_map",)}),
    "branch": ("branch linking", {"default": (), "lazy": (LAZY_BRANCH,)}),
    "gas": ("inlined gas updates", {"default": (), "gas": ("-Dpvm_gas_push",)}),
    "direct-next": ("direct dispatch to published successors", {
        "default": (), "direct-next": ("-Dpvm_direct_next",),
    }),
    "post-rw": ("resident post-increment stores", {"default": (), "post-rw": ("-Dpvm_fusion_post_rw",)}),
    "directional": ("directional dispatch", {"default": (), "directional": (DIRECTIONAL,)}),
    "directional-branch": ("lazy linking with directional dispatch", {
        "directional": (DIRECTIONAL,), "both": (DIRECTIONAL, LAZY_BRANCH),
    }),
}
IMPORTS = ["-I", "rx-pvm=pvm", "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
           "-I", "llvm=vendor/xllc-bindings/bindings/llvm"]
LIBC = ["-I", "vendor/xllc-bindings/bindings/libc"]
DRIVERS = (("perf", "perf"), ("guest", "guests"))


def digest(path):
    """Identify the exact bytes used for each input or executable."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dispatch_imports(out):
    """Use the pre-change interpreter with the current drivers and libraries."""
    root = out / Path(tempfile.mkdtemp(dir=out)).name / "previous-pvm"
    shutil.copytree("pvm", root)
    source = root / "interpreter.xlls"
    source.write_bytes(subprocess.check_output(["git", "show", f"{BEFORE_BASES}:pvm/interpreter.xlls"]))
    if digest(source) != BEFORE_HASH:
        raise ValueError("unexpected dispatch control")
    return root, [f"rx-pvm={root}" if arg == "rx-pvm=pvm" else arg for arg in IMPORTS]


def build(arm, source, example, env, out, defines, *, imports=IMPORTS):
    """Reuse Cargo dependencies but retain a separate executable after each link."""
    dest = out / f"{arm}-{source}"
    obj = dest.with_suffix(".o").resolve()
    imports = imports + LIBC if source == "guest" else imports
    compiler = bench.HERE / "bench_compiler.py"
    args = [bench.HERE / f"{source}.xlls", *imports, "-O3", *defines]
    subprocess.run([compiler, "test", *args], env=env, check=True)
    subprocess.run([compiler, "build", *args, "--emit=obj", "-o", obj], env=env, check=True)
    link(dest, example, env, out)
    return dict(compiler=json.loads(dest.with_suffix(".json").read_text()),
                object=digest(obj), binary=digest(dest))


def link(dest, example, env, out):
    """Relink the checked driver against exactly one bridge object."""
    obj = dest.with_suffix(".o").resolve()
    features = ["--features", "polkavm-linker"] if example == "guests" else []
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", example, *features,
                    "--manifest-path", bench.HERE / "reference/Cargo.toml"],
                   env=dict(env, PVM_BRIDGE=str(obj)), check=True)
    shutil.copy2(out / "target/release/examples" / example, dest)


def check_builds(builds, variants, fused):
    """Reject missing flags, stale links and compiler differences before sampling."""
    # Reject reports for another comparison before reading either arm.
    if builds.keys() != variants.keys():
        raise ValueError("unexpected comparison arms")
    for source, _ in DRIVERS:
        control, candidate = [builds[arm][source] for arm in variants]
        # An identical object or driver indicates an ineffective define or a stale link.
        if any(control[key] == candidate[key] for key in ("object", "binary")):
            raise ValueError(f"identical {source} builds")
        for arm, build_info in zip(variants, (control, candidate), strict=True):
            flags = [a for a in build_info["compiler"]["xllc"] if a.startswith("-D")]
            expected = [*variants[arm], FUSION] if fused else list(variants[arm])
            # Both builds keep the same fusion setting.
            if flags != expected:
                raise ValueError(f"unexpected {arm} defines")
        # The compiler wrapper also validates the requested optimization and target.
        if any(control["compiler"][k] != candidate["compiler"][k] for k in ("clang", "version")):
            raise ValueError("different compiler or target")


def check_dispatch_commands(data, previous=None):
    """Allow only the selected source or define and the object destination to vary."""
    isa = bench.native_isa(data["arch"], data.get("os", "Linux"))
    target = flags(isa) if isa else []
    builds = data["builds"]
    tool = builds["default"]["perf"]["compiler"]["xllc"][0]
    for arm, defines in EXPERIMENTS[data["experiment"]][1].items():
        root = previous if arm == "previous" else "pvm"
        imports = [f"rx-pvm={root}" if arg == "rx-pvm=pvm" else arg for arg in IMPORTS]
        for src, _ in DRIVERS:
            compiler = builds[arm][src]["compiler"]
            argv = compiler["xllc"]
            extra = LIBC if src == "guest" else []
            prefix = [tool, "build", str(bench.HERE / f"{src}.xlls"), *imports, *extra,
                      "-O3", *defines, "--emit=obj", "-o"]
            suffix = [*("--clang-arg=" + arg for arg in target), "--verbose"]
            # Older default-ISA reports predate the explicit project opt-out.
            if not target and "--no-config" in argv:
                suffix.insert(0, "--no-config")
            if (len(argv) != len(prefix) + 1 + len(suffix) or argv[:len(prefix)] != prefix
                    or argv[-len(suffix):] != suffix
                    or Path(argv[len(prefix)]).name != f"{arm}-{src}.o"):
                raise ValueError("unexpected dispatch command")
            if [x for x in compiler["clang"] if x.startswith(("-O", "-m"))] != ["-O3", *target]:
                raise ValueError("unexpected dispatch target")


def schedule(pair, experiment):
    """Keep archived six-pair protocols and give both dispatch comparisons eight pairs."""
    rounds = 8 if experiment in ("dispatch-bases", "dynamic-tail") else bench.ROUNDS
    return [list(pair), list(reversed(pair))] * (rounds // 2)


def series(source, cases, folder, out, pair, experiment=None):
    """Time adjacent pairs, reversing which implementation launches first each round."""
    order = schedule(pair, experiment)
    return ordered_series(source, cases, folder, out, order)


def ordered_series(source, cases, folder, out, order):
    """Launch a fresh checked process per arm and case in the specified order."""
    rounds = []
    # Keep every case together within each round.
    for arms in order:
        row = {arm: {} for arm in arms}
        for case in cases:
            for arm in arms:
                driver = (out / f"{arm}-{source}").resolve()
                lines = subprocess.check_output([driver, "sample", "rx", case], cwd=folder,
                                                text=True, timeout=600).splitlines()
                row[arm][case] = bench.samples(lines, "rx", case)
        rounds.append(row)
    return dict(cases=cases, rounds=rounds, order=order)


def summary(data):
    """Reconstruct every window from the retained raw calls."""
    bench.validate_protocol(data)
    # Earlier offset map reports predate the experiment selector.
    experiment = data.get("experiment", "map")
    if experiment not in EXPERIMENTS:
        raise ValueError("unknown PVM experiment")
    title, variants = EXPERIMENTS[experiment]
    # Archived reports predate the opt-in default and always used fusion.
    # Direct dispatch was introduced after the split and always runs unfused.
    if experiment in ("direct-next", "dispatch-bases", "dynamic-tail") and "pvm_fusion" not in data:
        raise ValueError("missing dispatch fusion setting")
    fused = data.get("pvm_fusion", True)
    # Newly recorded comparisons reserve fusion for the resident store experiment.
    if "pvm_fusion" in data and fused is not (experiment == "post-rw"):
        raise ValueError("unexpected comparison fusion setting")
    check_builds(data["builds"], variants, fused)
    if experiment == "dispatch-bases":
        current = BASES_HASH if data["revision"] == BASES_REVISION else digest(Path("pvm/interpreter.xlls"))
        expected = {"previous": BEFORE_HASH, "default": current}
        if (data.get("baseline") != BEFORE_BASES or data.get("interpreters") != expected
                or expected["previous"] == expected["default"]):
            raise ValueError("unexpected dispatch sources")
        previous = Path(data.get("previous_root", ""))
        if previous.name != "previous-pvm" or previous.parent.parent != bench.OUT.with_name("lazy-dispatch-bases"):
            raise ValueError("unexpected control root")
        check_dispatch_commands(data, previous)
    elif experiment == "dynamic-tail":
        if data["arch"] != "x86_64" or data.get("rustflags") != f"-C target-cpu={bench.X86_TARGET}":
            raise ValueError("unexpected dynamic tail target")
        check_dispatch_commands(data)
    pair = tuple(variants)
    control, candidate = pair
    micro = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
    # Use the reader from the measured revision so the fixture manifest agrees.
    if (data["micro"]["cases"] != micro or data["guests"]["cases"] != guests.CASES
            or data["fixture"] != digest(bench.FIXTURE) or set(data["fixtures"]) != set(guests.CASES)):
        raise ValueError("unexpected workload manifest")
    order = schedule(pair, experiment)
    lines = [f"## Ragnaröx {title}", "", f"{data['cpu']} · {data['arch']} · {data['revision'][:8]}", "",
             f"Median µs, {control} → {candidate} ({candidate}/{control}). Below 1× means less time with the candidate.",
             f"{len(order)} process pairs per case with alternating order. Reuse takes the median of ten calls per process first.",
             "", "| Case | Process-first | Fresh admission | Reused |", "|---|---:|---:|---:|"]
    # Older reports identify the control through the recorded revision alone.
    if "baseline" in data:
        lines.insert(3, f"Control uses {data['baseline']}.")
    ratios = [[] for _ in bench.WINDOWS]
    for group in (data["micro"], data["guests"]):
        bench.validate_ordered(group, order)
        for case in group["cases"]:
            row = [case]
            for i, (_, window) in enumerate(bench.WINDOWS):
                a, b = [bench.elapsed(group, arm, case, window) for arm in pair]
                ratios[i].append(b / a)
                row.append(f"{a/1000:.3f} → {b/1000:.3f} ({b/a:.3f}×)")
            lines.append("| " + " | ".join(row) + " |")
    lines.append("| Geometric mean | " + " | ".join(f"{statistics.geometric_mean(r):.3f}×" for r in ratios) + " |")
    return "\n".join(lines) + "\n"


def prepare_inputs(out, cargo, control):
    """Share one checked set of guest snapshots and synthetic inputs across all arms."""
    folder = out / "guests"
    guests.prepare(folder, cargo, POLKAVM)
    paths = {case: folder / f"{case}.fixture" for case in guests.CASES}
    # Require the untimed preparation process to recreate every snapshot.
    for path in paths.values():
        path.unlink(missing_ok=True)
    subprocess.run([(out / f"{control}-guest").resolve(), "prepare"], cwd=folder, check=True, timeout=3300)
    fixtures = {case: digest(path) for case, path in paths.items()}
    cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
    return folder, paths, fixtures, cases


def main():
    """Generate one checked fixture set for both builds and preserve its identity."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", choices=ACTIVE, default="map")
    parser.add_argument("--check-interpreter", action="store_true",
                        help="run the PVM suite for each selected option build before sampling")
    args = parser.parse_args()
    experiment = args.experiment
    _, variants = EXPERIMENTS[experiment]
    pair = tuple(variants)
    out = bench.OUT.with_name(f"lazy-{experiment}")
    out.mkdir(parents=True, exist_ok=True)
    # An interrupted comparison must not leave an earlier report in place.
    for name in ("summary.md", "results.json"):
        (out / name).unlink(missing_ok=True)
    # Avoid recording local edits under the identity of a clean commit.
    if bench.output("git", "status", "--porcelain"):
        raise ValueError("expected a clean checkout")
    revision = bench.output("git", "rev-parse", "HEAD")
    arch = platform.machine()
    # Run the tail comparison only on its native measurement host.
    if experiment == "dynamic-tail" and (arch != "x86_64" or platform.system() != "Linux"):
        raise ValueError("dynamic tail comparison requires native x86-64 Linux")
    isa = bench.native_isa(arch, platform.system()) or ""
    cargo = out.parent.resolve() / "cargo-home"
    # The resident store handler requires the parent flag on both arms.
    fused = experiment == "post-rw"
    env = dict(os.environ, XLLC=os.getenv("XLLC", "build/xllc"), PVM_FUSION=str(int(fused)),
               RX_BENCH_ISA=isa, RX_BENCH_OPT="O3", CARGO_HOME=str(cargo),
               CARGO_TARGET_DIR=str(out.resolve() / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["RUSTFLAGS"] = " ".join(bench.rust_flags(bench.target_info(isa))) if isa else ""
    # Exercise the same opt-in configurations and target as the native drivers.
    if args.check_interpreter:
        for defines in variants.values():
            # The normal suite covers the unmodified default.
            if fused or defines:
                subprocess.run([bench.HERE / "bench_compiler.py", "test", "tests/pvm",
                                *IMPORTS, *LIBC, "-O3", *defines], env=env, check=True)
    roots = dict.fromkeys(pair, IMPORTS)
    if experiment == "dispatch-bases":
        previous, roots["previous"] = dispatch_imports(out)
    builds = {arm: {s: build(arm, s, e, env, out, defines, imports=roots[arm]) for s, e in DRIVERS}
              for arm, defines in variants.items()}
    check_builds(builds, variants, fused)
    folder, paths, fixtures, cases = prepare_inputs(out, cargo, pair[0])
    data = dict(schema=bench.SCHEMA, windows=bench.INDICES, revision=revision, experiment=experiment,
                pvm_fusion=fused, baseline="directional dispatch with eager branch linking "
                + ("and fusion" if fused else "without fusion"),
                cpu=bench.cpu_model(), arch=arch, os=platform.system(), compiler=bench.output(env["XLLC"], "--version"),
                rust=bench.output("rustc", "--version"), rustflags=env["RUSTFLAGS"], builds=builds,
                fixture=digest(bench.FIXTURE), fixtures=fixtures, micro=series("perf", cases, folder, out, pair, experiment),
                guests=series("guest", guests.CASES, folder, out, pair, experiment))
    if experiment == "dispatch-bases":
        data["baseline"] = BEFORE_BASES
        data["previous_root"] = str(previous)
        data["interpreters"] = dict(previous=digest(previous / "interpreter.xlls"),
                                    default=digest(Path("pvm/interpreter.xlls")))
    # Verify inputs and executables again after the last process exits.
    if fixtures != {case: digest(path) for case, path in paths.items()}:
        raise ValueError("changed guest fixtures")
    for arm in pair:
        for source, _ in DRIVERS:
            # Every process must have used the driver built for its arm.
            if digest(out / f"{arm}-{source}") != builds[arm][source]["binary"]:
                raise ValueError("changed driver")
    # Do not publish results under a different checkout after a lengthy run.
    if bench.output("git", "rev-parse", "HEAD") != revision or bench.output("git", "status", "--porcelain"):
        raise ValueError("checkout changed during measurement")
    text = summary(data)
    (out / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    (out / "summary.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
