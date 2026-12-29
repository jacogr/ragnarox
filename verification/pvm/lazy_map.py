# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare eager and lazy offset maps or branch links in matched fresh processes."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess

import bench
import guests
from bench_compiler import FUSION
from doom_init import POLKAVM

EXPERIMENTS = {"map": "offset maps", "branch": "branch linking"}
ARMS = ("default", "lazy")
DRIVERS = (("perf", "perf"), ("guest", "guests"))


def digest(path):
    """Identify the exact bytes used for each input or executable."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(arm, source, example, env, out, flag):
    """Reuse Cargo dependencies but retain a separate executable after each link."""
    dest = out / f"{arm}-{source}"
    obj = dest.with_suffix(".o").resolve()
    defines = [flag] if arm == "lazy" else []
    imports = ["-I", "rx-pvm=pvm", "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
               "-I", "llvm=vendor/xllc-bindings/bindings/llvm"]
    # The guest harness needs the bindings for its memory checks.
    if source == "guest":
        imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
    compiler = bench.HERE / "bench_compiler.py"
    args = [bench.HERE / f"{source}.xlls", *imports, "-O3", *defines]
    subprocess.run([compiler, "test", *args], env=env, check=True)
    subprocess.run([compiler, "build", *args, "--emit=obj", "-o", obj], env=env, check=True)
    features = ["--features", "polkavm-linker"] if source == "guest" else []
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", example, *features,
                    "--manifest-path", bench.HERE / "reference/Cargo.toml"],
                   env=dict(env, PVM_BRIDGE=str(obj)), check=True)
    shutil.copy2(out / "target/release/examples" / example, dest)
    return dict(compiler=json.loads(dest.with_suffix(".json").read_text()),
                object=digest(obj), binary=digest(dest))


def check_builds(builds, flag):
    """Reject missing flags, stale links and compiler differences before sampling."""
    for source, _ in DRIVERS:
        control, lazy = [builds[arm][source] for arm in ARMS]
        # An identical object or driver indicates an ineffective define or a stale link.
        if any(control[key] == lazy[key] for key in ("object", "binary")):
            raise ValueError(f"identical {source} builds")
        for arm, build_info in zip(ARMS, (control, lazy), strict=True):
            flags = [a for a in build_info["compiler"]["xllc"] if a.startswith("-D")]
            expected = [flag, FUSION] if arm == "lazy" else [FUSION]
            # Both builds keep the same default fusion setting.
            if flags != expected:
                raise ValueError(f"unexpected {arm} defines")
        # The compiler wrapper also validates the requested optimization and target.
        if any(control["compiler"][k] != lazy["compiler"][k] for k in ("clang", "version")):
            raise ValueError("different compiler or target")


def series(source, cases, folder, out):
    """Time adjacent pairs, reversing which implementation launches first each round."""
    rounds, order = [], []
    # Give each variant three first launches without separating a case pair.
    for i in range(bench.ROUNDS):
        arms = list(ARMS if i % 2 == 0 else ARMS[::-1])
        order.append(arms)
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
        raise ValueError("unknown lazy experiment")
    check_builds(data["builds"], f"-Dpvm_lazy_{experiment}")
    micro = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
    # Use the reader from the measured revision so the fixture manifest agrees.
    if (data["micro"]["cases"] != micro or data["guests"]["cases"] != guests.CASES
            or data["fixture"] != digest(bench.FIXTURE) or set(data["fixtures"]) != set(guests.CASES)):
        raise ValueError("unexpected workload manifest")
    lines = [f"## Ragnaröx {EXPERIMENTS[experiment]}", "", f"{data['cpu']} · {data['arch']} · {data['revision'][:8]}", "",
             "Median µs, default → lazy (lazy/default). Below 1× means less time with the opt-in build.",
             f"{bench.ROUNDS} process pairs per case with alternating order. Reuse takes the median of ten calls per process first.",
             "", "| Case | Process-first | Fresh admission | Reused |", "|---|---:|---:|---:|"]
    ratios = [[] for _ in bench.WINDOWS]
    for group in (data["micro"], data["guests"]):
        bench.validate(group, ARMS)
        for case in group["cases"]:
            row = [case]
            for i, (_, window) in enumerate(bench.WINDOWS):
                a, b = [bench.elapsed(group, arm, case, window) for arm in ARMS]
                ratios[i].append(b / a)
                row.append(f"{a/1000:.3f} → {b/1000:.3f} ({b/a:.3f}×)")
            lines.append("| " + " | ".join(row) + " |")
    lines.append("| Geometric mean | " + " | ".join(f"{statistics.geometric_mean(r):.3f}×" for r in ratios) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Generate one checked fixture set for both builds and preserve its identity."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", choices=EXPERIMENTS, default="map")
    experiment = parser.parse_args().experiment
    flag = f"-Dpvm_lazy_{experiment}"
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
    isa = bench.X86_TARGET if arch == "x86_64" else ""
    cargo = out.parent.resolve() / "cargo-home"
    env = dict(os.environ, XLLC=os.getenv("XLLC", "build/xllc"), PVM_FUSION="1",
               RX_BENCH_ISA=isa, RX_BENCH_OPT="O3", CARGO_HOME=str(cargo),
               CARGO_TARGET_DIR=str(out.resolve() / "target"))
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["RUSTFLAGS"] = f"-C target-cpu={isa}" if isa else ""
    builds = {arm: {s: build(arm, s, e, env, out, flag) for s, e in DRIVERS} for arm in ARMS}
    check_builds(builds, flag)
    folder = out / "guests"
    guests.prepare(folder, cargo, POLKAVM)
    paths = {case: folder / f"{case}.fixture" for case in guests.CASES}
    # Require the untimed preparation process to recreate every snapshot.
    for path in paths.values():
        path.unlink(missing_ok=True)
    subprocess.run([(out / "default-guest").resolve(), "prepare"], cwd=folder, check=True, timeout=3300)
    fixtures = {case: digest(path) for case, path in paths.items()}
    cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
    data = dict(schema=bench.SCHEMA, windows=bench.INDICES, revision=revision, experiment=experiment,
                cpu=bench.cpu_model(), arch=arch, compiler=bench.output(env["XLLC"], "--version"),
                rust=bench.output("rustc", "--version"), rustflags=env["RUSTFLAGS"], builds=builds,
                fixture=digest(bench.FIXTURE), fixtures=fixtures, micro=series("perf", cases, folder, out),
                guests=series("guest", guests.CASES, folder, out))
    # Verify inputs and executables again after the last process exits.
    if fixtures != {case: digest(path) for case, path in paths.items()}:
        raise ValueError("changed guest fixtures")
    for arm in ARMS:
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
