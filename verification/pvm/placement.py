# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Manual Linux x86-64-v3 experiment on the placement of prepared dispatch."""

from itertools import combinations
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess

import bench
import guests
import lazy_map as maps
import linked
from doom_init import LLVM, symbols

OUT = bench.OUT.with_name("placement")
ARMS = ("default", "nop", "early", "direct-next")
EXCLUDED = {"thread.div.u.word", "thread.div.s.word", "thread.div.u", "thread.div.s",
            "thread.rem.u", "thread.rem.s"}
# Read-only signatures for the emitted compare, short jump, loads and indirect jump.
GUARD = bytes.fromhex("48 39 b7 c8 00 00 00 76 0d")
TAIL = bytes.fromhex("48 8b 87 d0 00 00 00 48 8b 04 f0 ff e0")
NOP = bytes.fromhex("66 0f 1f 84 00 00 00 00 00")
WINDOW = {"default": GUARD + TAIL, "nop": NOP + TAIL, "early": TAIL + NOP}


def sites():
    """Limit both placement controls to the same single-exit ready callers."""
    source = Path("pvm/interpreter.xlls").read_text()
    functions = re.finditer(r"^define private %Target @(thread\.[\w.]+)\(.*?^}", source, re.M | re.S)
    names = {m[1] for m in functions if "musttail call i32 @thread.ready(" in m[0]}
    # Any change in the candidate population requires a fresh inspection.
    if len(names) != 82 or not EXCLUDED <= names:
        raise ValueError("unexpected direct dispatch sites")
    return sorted(names - EXCLUDED)


def control(assembly, names, early):
    """Replace only the guard in compiler-emitted assembly, leaving labels intact."""
    lines = assembly.splitlines(keepends=True)
    labels = {line.partition(":")[0]: i for i, line in enumerate(lines) if line.startswith(".Lthread.")}
    # Retain exact instruction boundaries and reject labels or directives inside a window.
    for name in names:
        start = labels[".L" + name]
        end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith(".Lfunc_end"))
        ops = [(i, " ".join(lines[i].split("#")[0].split())) for i in range(start + 1, end)]
        ops = [(i, op) for i, op in ops if op]
        guard, = [j for j, (_, op) in enumerate(ops) if "200(%rdi)" in op]
        cmp, branch, load, index, jump, target = ops[guard:guard + 6]
        # The short branch must skip precisely the two loads and the tail jump.
        if (cmp[1] != "cmpq %rsi, 200(%rdi)" or not re.fullmatch(r"jbe \.LBB\d+_\d+", branch[1])
                or target[1] != branch[1][4:] + ":" or load[1] != "movq 208(%rdi), %rax"
                or index[1] != "movq (%rax,%rsi,8), %rax" or jump[1] != "jmpq *%rax"):
            raise ValueError(f"unexpected guard in {name}")
        lines[cmp[0]] = lines[branch[0]] = ""
        lines[jump[0] if early else cmp[0]] += "\t.nops 9\n"
    return "".join(lines)


def verify(reference, actual, offsets, arm):
    """Compare every text byte and check both the opcode and position of each tail."""
    cursor = 0
    # Walk in address order so gaps, adjacent functions and the suffix are checked too.
    for at in sorted(offsets):
        end = at + len(WINDOW["default"])
        if (at < cursor or reference[cursor:at] != actual[cursor:at]
                or reference[at:end] != WINDOW["default"] or actual[at:end] != WINDOW[arm]):
            raise ValueError(f"unexpected {arm} text at or before {at:#x}")
        cursor = end
    # Reject any extra code after the last handler.
    if len(actual) != len(reference) or actual[cursor:] != reference[cursor:]:
        raise ValueError(f"unexpected {arm} text suffix")


def layout(driver, source, local):
    """Use the same exported anchors as the linked dispatch diagnostic."""
    table = symbols(driver)
    base, = {table[key][0] - local[key][0] for key in (f"rx_{source}_prepare", "bits.at")}
    headers = bench.output(LLVM / "llvm-objdump", "-h", driver)
    vma, = [int(row.split()[3], 16) for row in headers.splitlines() if row.split()[1:2] == [".text"]]
    return base, vma


def controls(source, example, compiler, env, out):
    """Assemble two controls and verify their objects and final linked text."""
    names = sites()
    original = out / f"default-{source}"
    asm = original.with_suffix(".s")
    args = compiler["xllc"].copy()
    args[args.index("--emit=obj")] = "--emit=asm"
    args[args.index("-o") + 1] = str(asm)
    args.remove("--verbose")
    subprocess.run(args, check=True)
    clang = [compiler["clang"][0], "-march=x86-64-v3", "-mtune=generic", "-c"]
    named = out / "named.o"
    subprocess.run([*clang, "-Wa,-L", asm, "-o", named], check=True)
    local = symbols(named)
    code = linked.text_section(original.with_suffix(".o"), out)
    # Private symbols are useful only if their assembly reproduces the measured text.
    if code != linked.text_section(named, out):
        raise ValueError("default assembly differs from object")
    base, vma = layout(original, source, local)
    text = linked.text_section(original, out)
    offsets, addresses = [], {}
    # Recover each guard within the bounds of its own function.
    for name in names:
        start, size = local[".L" + name]
        body = code[start:start + size]
        # These leaf handlers have no relocations. Verify the linked entry itself.
        entry = base + start - vma
        if (start < local[f"rx_{source}_prepare"][0] or start + size > local["bits.at"][0]
                or text[entry:entry + size] != body or body.count(WINDOW["default"]) != 1):
            raise ValueError(f"unexpected encoding in {name}")
        at = start + body.index(WINDOW["default"])
        offsets.append(at)
        tail = base + at + len(TAIL) - 2
        addresses[name] = dict(entry=base + start, default=tail + len(GUARD), nop=tail + len(NOP), early=tail)
    builds = {}
    # The assembler writes fresh objects. Never edit a driver or object in place.
    for arm in ("nop", "early"):
        dest = out / f"{arm}-{source}"
        path, obj = dest.with_suffix(".s"), dest.with_suffix(".o")
        path.write_text(control(asm.read_text(), names, arm == "early"))
        subprocess.run([*clang, path, "-o", obj], check=True)
        verify(code, linked.text_section(obj, out), offsets, arm)
        maps.link(dest, example, env, out)
        # Compare linked virtual addresses, independent of the runtime ASLR slide.
        if layout(dest, source, local) != (base, vma):
            raise ValueError("changed linked placement")
        verify(text, linked.text_section(dest, out), [base + x - vma for x in offsets], arm)
        builds[arm] = dict(assembly=maps.digest(path), object=maps.digest(obj), binary=maps.digest(dest))
    return builds, addresses


def schedule():
    """Two Williams squares balance positions and every ordered pair of neighbours."""
    return [[ARMS[(i + shift) % 4] for i in (0, 1, 3, 2)] for shift in range(8)]


def summary(data):
    """Derive all six contrasts from the same eight rounds and retain paired wins."""
    bench.validate_protocol(data)
    cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
    # Verify both manifests and the exact schedule before calculating ratios.
    for source, expected in (("perf", cases), ("guest", guests.CASES)):
        bench.validate_ordered(data[source], schedule())
        if data[source]["cases"] != expected:
            raise ValueError(f"unexpected {source} workloads")
    lines = ["## Ragnaröx dispatch placement", "", f"{data['revision']} · {data['cpu']} · x86-64-v3",
             "", "76 guarded sites in each placement control. Direct-next covers all 82 sites.",
             "Median wall µs, second/first ratio and rounds with a faster second arm. Lower ratios are faster."]
    # Pair observations within each case and round without timing another process.
    for first, second in combinations(ARMS, 2):
        lines.extend(["", f"### {first} → {second}", "", "| Case | Process-first | Fresh admission | Reused |",
                      "| --- | ---: | ---: | ---: |"])
        ratios = [[] for _ in bench.WINDOWS]
        for group in (data["perf"], data["guest"]):
            for case in group["cases"]:
                row = [case]
                for i, (_, window) in enumerate(bench.WINDOWS):
                    a, b = [bench.elapsed(group, arm, case, window) for arm in (first, second)]
                    ratios[i].append(b / a)
                    wins = sum(statistics.median(x["wall_ns"] for x in r[second][case][window]) <
                               statistics.median(x["wall_ns"] for x in r[first][case][window])
                               for r in group["rounds"])
                    row.append(f"{a/1000:.3f} → {b/1000:.3f} · {b/a:.4f}× ({wins}/8)")
                lines.append("| " + " | ".join(row) + " |")
        lines.append("| Geometric mean | " + " | ".join(f"{statistics.geometric_mean(r):.4f}×" for r in ratios) + " |")
    return "\n".join(lines) + "\n"


def main():
    """Build on native Linux, check both links, then sample the common inputs."""
    # Require the same clean host and ISA as the native comparison workflow.
    if platform.system() != "Linux" or platform.machine() != "x86_64" or bench.output("git", "status", "--porcelain"):
        raise ValueError("expected a clean native Linux x86-64 checkout")
    OUT.mkdir(parents=True, exist_ok=True)
    # A failed run must leave no stale reports.
    for name in ("summary.md", "results.json"):
        (OUT / name).unlink(missing_ok=True)
    revision = bench.output("git", "rev-parse", "HEAD")
    cargo = OUT.parent.resolve() / "cargo-home"
    env = dict(os.environ, XLLC="build/xllc", PVM_FUSION="0", RX_BENCH_ISA=bench.X86_TARGET, RX_BENCH_OPT="O3",
               CARGO_HOME=str(cargo), CARGO_TARGET_DIR=str(OUT.resolve() / "target"),
               RUSTFLAGS=f"-C target-cpu={bench.X86_TARGET}")
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    _, variants = maps.EXPERIMENTS["direct-next"]
    builds = {arm: {src: maps.build(arm, src, ex, env, OUT, flags) for src, ex in maps.DRIVERS}
              for arm, flags in variants.items()}
    maps.check_builds(builds, variants, False)
    addresses = {}
    # Generate both placements from one ordinary assembly per driver.
    for src, ex in maps.DRIVERS:
        extra, addresses[src] = controls(src, ex, builds["default"][src]["compiler"], env, OUT)
        # Retain hashes for both generated controls alongside the normal builds.
        for arm, info in extra.items():
            builds.setdefault(arm, {})[src] = info
    folder, paths, fixtures, cases = maps.prepare_inputs(OUT, cargo, "default")
    data = dict(schema=bench.SCHEMA, windows=bench.INDICES, revision=revision, cpu=bench.cpu_model(),
                arch=platform.machine(), os=platform.system(), isa=bench.X86_TARGET,
                compiler=bench.output(env["XLLC"], "--version"), rust=bench.output("rustc", "--version"),
                rustflags=env["RUSTFLAGS"], pvm_fusion=False, builds=builds, addresses=addresses,
                excluded=sorted(EXCLUDED), fixtures=fixtures, fixture=maps.digest(bench.FIXTURE))
    # Time only uninstrumented drivers. Each sample checks its result.
    for src, inputs in (("perf", cases), ("guest", guests.CASES)):
        data[src] = maps.ordered_series(src, inputs, folder, OUT, schedule())
        # Verify the exact drivers after the last launch for this group.
        for arm in ARMS:
            if maps.digest(OUT / f"{arm}-{src}") != builds[arm][src]["binary"]:
                raise ValueError("driver changed")
    # Keep the checked identities bound to the entire measurement.
    if (fixtures != {case: maps.digest(path) for case, path in paths.items()}
            or bench.output("git", "rev-parse", "HEAD") != revision or bench.output("git", "status", "--porcelain")):
        raise ValueError("inputs changed")
    text = summary(data)
    (OUT / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    (OUT / "summary.md").write_text(text)


if __name__ == "__main__":
    main()
