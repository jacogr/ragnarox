# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Manual Linux experiment on the placement of prepared dispatch."""

import argparse
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import tempfile

import bench
import guests
import lazy_map as maps
import linked
from doom_init import LLVM, symbols
from bench_compiler import flags as target_flags, machine_args

ARMS = ("default", "nop", "early", "direct-next")
ALIGN = {"padded": 1, "align16": 16, "align32": 32}
PACKING = ("default", "direct-next", "restored", "plus16")
SLOTS = {"slot32": 32, "slot64": 64}
PACKING_MODES = {"packing": PACKING, "slots": ("default", "direct-next", *SLOTS)}
ENTRY = {"default": 16, "direct-next": 16, "entry32": 32, "entry64": 64}
CHECKED_MODES = {"checked": {"default": 16, "checked32": 32}, "checked64": {"default": 16, "checked64": 64}}
ENTRY_MODES = {"entry": ENTRY, **CHECKED_MODES}
# Replay recognizes the legacy layouts. New runs use ENTRY_MODES only.
MODES = {"placement": ARMS, "alignment": ("default", *ALIGN), **PACKING_MODES,
         **{mode: tuple(arms) for mode, arms in ENTRY_MODES.items()}}
FULL = (*PACKING_MODES, *ENTRY_MODES)
EXCLUDED = {"thread.div.u.word", "thread.div.s.word", "thread.div.u", "thread.div.s",
            "thread.rem.u", "thread.rem.s"}
# Historical alignment reports recorded a nine-byte guard and two loads.
LEGACY_GUARD_BYTES = 9
LEGACY_LOAD_BYTES = 7 + 4


def sites():
    """Locate ready callers and retain the single-exit subset for archived reports."""
    source = Path("pvm/interpreter.xlls").read_text()
    functions = re.finditer(r"^define private %Target @(thread\.[\w.]+)\(.*?^}", source, re.M | re.S)
    names = {m[1] for m in functions if "musttail call i32 @thread.ready(" in m[0]}
    # Any change in the candidate population requires a fresh inspection.
    if len(names) != 82 or not EXCLUDED <= names:
        raise ValueError("unexpected direct dispatch sites")
    return sorted(names - EXCLUDED)


def layout(driver, source, local):
    """Use the same exported anchors as the linked dispatch diagnostic."""
    table = symbols(driver)
    base, = {table[key][0] - local[key][0] for key in (f"rx_{source}_prepare", "bits.at")}
    headers = bench.output(LLVM / "llvm-objdump", "-h", driver)
    vma, = [int(row.split()[3], 16) for row in headers.splitlines() if row.split()[1:2] == [".text"]]
    return base, vma


def inspect_named(original, source, named, out):
    """Use inspection symbols only if the entire measured text matches."""
    local = symbols(named)
    code = linked.text_section(original.with_suffix(".o"), out)
    # Private symbols are useful only if the companion reproduces the measured text.
    if code != linked.text_section(named, out):
        raise ValueError("companion differs from object")
    base, vma = layout(original, source, local)
    text = linked.text_section(original, out)
    return local, code, base, vma, text


def extra_padding(arm, row):
    """Count only bytes beyond the existing direct span, which already includes alignment."""
    direct = row["direct-next"]
    # Round the body length independently of the entry or jump address.
    if arm in SLOTS:
        quantum = SLOTS[arm]
        slot = (direct["size"] + quantum - 1) // quantum * quantum
        return slot - direct["span"]
    return {"direct-next": 0, "plus16": 16, "restored": row["default"]["span"] - direct["span"]}[arm]


def validate_packing(rows, arms):
    """Require the requested spans, cumulative direct offsets and one slide per link."""
    # Reject incomplete site or arm inventories.
    if set(rows) != set(sites()) | EXCLUDED or any(set(row) != set(arms) for row in rows.values()):
        raise ValueError("unexpected packing sites")
    # Account for every inserted byte, including between groups of direct handlers.
    for arm in arms:
        slide, = {r[arm]["entry"] - r[arm]["offset"] for r in rows.values()}
        delta = end = 0
        # Traverse handlers in their original direct order.
        for row in sorted(rows.values(), key=lambda r: r["direct-next"]["offset"]):
            current, checked, direct = row[arm], row["default"], row["direct-next"]
            size, start = current["size"], current["offset"]
            # Validate alignment, non-overlap and matching successor symbols.
            if (slide < 0 or start < end or current["entry"] <= 0 or current["entry"] % 16 or size <= 0
                    or size + current["padding"] > current["span"] or current["following"] != direct["following"]
                    or not re.fullmatch("[0-9a-f]{64}", current["sha256"])):
                raise ValueError(f"invalid {arm} handler layout")
            end = start + current["span"]
            # The restored variant must occupy the original checked offsets.
            if arm == "restored" and start != checked["offset"]:
                raise ValueError("changed checked spacing")
            # The unmodified checked arm defines the target layout.
            if arm == "default":
                # No generated padding belongs to the reference.
                if current["padding"]:
                    raise ValueError("padded default")
                continue
            pad = extra_padding(arm, row)
            # Only trailing padding may differ across direct builds.
            if (pad < 0 or pad % 16 or current["padding"] != pad or current["span"] != direct["span"] + pad
                    or start != direct["offset"] + delta or size != direct["size"]
                    or current["sha256"] != direct["sha256"]):
                raise ValueError(f"unexpected {arm} packing")
            delta += pad


def entry_source(boundary):
    """Change only the declaration alignment on the exact ready caller set."""
    source = Path("pvm/interpreter.xlls").read_text()
    names = set(sites()) | EXCLUDED
    pattern = re.compile(r"^(define private %Target @(thread\.[\w.]+)\(.*\) align )16( \{)$", re.M)
    found = [m[2] for m in pattern.finditer(source) if m[2] in names]
    # Require exactly one aligned declaration for each selected handler.
    if sorted(found) != sorted(names):
        raise ValueError("unexpected handler declarations")
    return pattern.sub(lambda m: f"{m[1]}{boundary}{m[3]}" if m[2] in names else m[0], source).encode()


def target(mode, arch):
    """Match the native benchmark flags and restrict ARM64 to the checked comparison."""
    # The existing placement experiments remain x86-64-v3 only.
    if arch == "x86_64":
        return bench.X86_TARGET, target_flags(bench.X86_TARGET), f"-C target-cpu={bench.X86_TARGET}"
    # Match both native Linux ARM64 compilers in the checked modes.
    if mode in CHECKED_MODES and arch == "aarch64":
        isa = bench.ARM_TARGET
        return isa, target_flags(isa), " ".join(bench.rust_flags(bench.target_info(isa)))
    raise ValueError("unsupported dispatch target")


def entry_builds(builds, env, out, mode):
    """Compile fresh PVM trees through the ordinary object and Cargo path."""
    flags = maps.EXPERIMENTS["direct-next"][1]["direct-next"] if mode == "entry" else ()
    # Fresh roots prevent stale modules from affecting import resolution.
    for arm, boundary in ENTRY_MODES[mode].items():
        # The 16-byte controls already use the checkout.
        if boundary == 16:
            continue
        root = Path(tempfile.mkdtemp(prefix=arm + "-", dir=out)) / "pvm"
        shutil.copytree("pvm", root)
        (root / "interpreter.xlls").write_bytes(entry_source(boundary))
        imports = [f"rx-pvm={root}" if arg == "rx-pvm=pvm" else arg for arg in maps.IMPORTS]
        builds[arm] = {src: maps.build(arm, src, ex, env, out, flags, imports=imports) for src, ex in maps.DRIVERS}
        # Bind the measured objects to the declaration changes for replay.
        for info in builds[arm].values():
            info["interpreter"] = maps.digest(root / "interpreter.xlls")


def entries(source, builds, out, backend):
    """Locate private entries using an unlinked, symbol-preserving IR companion."""
    rows = {name: {} for name in sorted(set(sites()) | EXCLUDED)}
    ir, named = out / "inspect.ll", out / "inspect.o"
    # Inspect only after all ordinary object builds and links have completed.
    for arm in builds:
        dest = out / f"{arm}-{source}"
        compiler = builds[arm][source]["compiler"]
        args = compiler["xllc"]
        inputs = [a for a in args[2:args.index("--emit=obj")] if a != "-O3"]
        # Forward the measured ISA during guard selection as well as assembly.
        machine = machine_args(backend)
        subprocess.run([args[0], "expand", *inputs, *machine, "-o", ir], check=True)
        subprocess.run([compiler["clang"][0], "-O3", *backend,
                        "-Wa,-L", "-c", ir, "-o", named], check=True)
        local, code, base, vma, text = inspect_named(dest, source, named, out)
        # Inspection must leave both measured files intact before sampling.
        if (maps.digest(dest.with_suffix(".o")) != builds[arm][source]["object"]
                or maps.digest(dest) != builds[arm][source]["binary"]):
            raise ValueError(f"changed {arm} build during inspection")
        # Match every handler in the final link between two exported anchors.
        for name, row in rows.items():
            start, size = local[".L" + name]
            at = base + start - vma
            # Reject missing bodies or any disagreement with the actual linked bytes.
            if (size <= 0 or start < local[f"rx_{source}_prepare"][0] or start + size > local["bits.at"][0]
                    or text[at:at + size] != code[start:start + size]):
                raise ValueError(f"unverified {arm} entry {name}")
            row[arm] = base + start
    return rows


def schedule(arms):
    """Alternate pairs or use two Williams squares for the four-arm experiments."""
    # Reverse the two checked processes after every round.
    if len(arms) == 2:
        return [list(reversed(arms) if i % 2 else arms) for i in range(8)]
    return [[arms[(i + shift) % 4] for i in (0, 1, 3, 2)] for shift in range(8)]


def validate_addresses(rows, mode):
    """Check address relationships on replay, including both sides of each NOP split."""
    # Source alignment applies to every ready caller, including multi-exit handlers.
    if mode in ENTRY_MODES:
        # Require the full Cartesian product of handlers and builds.
        if set(rows) != set(sites()) | EXCLUDED or any(set(row) != set(ENTRY_MODES[mode]) for row in rows.values()):
            raise ValueError("unexpected entry sites")
        # Enforce each requested minimum even when the linker gives stronger alignment.
        for arm, boundary in ENTRY_MODES[mode].items():
            addresses = {row[arm] for row in rows.values()}
            # Distinct handlers must have distinct, positive, aligned addresses.
            if len(addresses) != 82 or any(at <= 0 or at % boundary for at in addresses):
                raise ValueError(f"invalid {arm} entries")
        return
    # Packing covers all ready handlers. The two guard experiments use 76.
    if mode in PACKING_MODES:
        return validate_packing(rows, MODES[mode])
    # Reject duplicate original entries even if their recorded jump offsets agree.
    if mode == "alignment" and len({r["default_entry"] for r in rows.values()}) != 76:
        raise ValueError("duplicate default entry")
    # Require one entry per handler in the current revision.
    if set(rows) != set(sites()) or len({r["entry"] for r in rows.values()}) != 76:
        raise ValueError("unexpected handler set")
    # Validate each recorded handler before reporting timing ratios.
    for row in rows.values():
        entry = row["entry"]
        # Dispatch callbacks retain their original 16-byte entry alignment.
        if entry <= 0 or entry % 16:
            raise ValueError("invalid handler entry")
        # The earlier jump must move by the entire nine-byte guard.
        if mode == "placement":
            if row["early"] <= entry or row["nop"] != row["default"] or row["early"] + 9 != row["default"]:
                raise ValueError("invalid original placement")
            continue
        guard = row["guard"]
        # The fixed prefix ends immediately before the unshifted jump.
        if (row["default_entry"] <= 0 or row["default_entry"] % 16 or guard <= entry
                or row["default"] - row["default_entry"] != row["padded"] - entry
                or row["loads"] != [guard + LEGACY_GUARD_BYTES, guard + LEGACY_GUARD_BYTES + 7]
                or row["padded"] != guard + LEGACY_GUARD_BYTES + LEGACY_LOAD_BYTES or set(row["padding"]) != set(ALIGN)):
            raise ValueError("invalid checked dispatch")
        # Only the minimum forward displacement satisfies this experiment.
        for arm, boundary in ALIGN.items():
            before = -row["padded"] % boundary
            if row[arm] != row["padded"] + before or row["padding"][arm] != [before, 32 - before]:
                raise ValueError(f"invalid {arm} split")


def validate_entry_builds(builds, mode, backend):
    """Check all entry commands against the ordinary benchmark wrapper on both bridges."""
    reference = builds["default"]["perf"]["compiler"]["xllc"]
    output, = [a for prev, a in zip(reference, reference[1:]) if prev == "-o"]
    folder = Path(output).parent
    # Allow replay from another checkout while requiring one common object directory.
    if not folder.is_absolute() or folder.name != mode or Path(reference[0]).name != "xllc":
        raise ValueError("unexpected entry build paths")
    # Each candidate shares one fresh root across bridges.
    for arm, boundary in ENTRY_MODES[mode].items():
        imports = maps.IMPORTS.copy()
        flags = ["-Dpvm_direct_next"] if mode == "entry" and arm != "default" else []
        # Accept only the requested source edit in each isolated candidate.
        if boundary != 16:
            digest = hashlib.sha256(entry_source(boundary)).hexdigest()
            root, = [a for a in builds[arm]["perf"]["compiler"]["xllc"] if a.startswith("rx-pvm=")]
            path = Path(root.removeprefix("rx-pvm="))
            # Require a fresh tree named for the candidate.
            if (not path.parent.name.startswith(arm + "-") or path.name != "pvm"
                    or any(info.get("interpreter") != digest for info in builds[arm].values())):
                raise ValueError(f"unexpected {arm} source")
            imports[imports.index("rx-pvm=pvm")] = root
        # Require the correct bridge, import roots, flags, object name and backend.
        for src, info in builds[arm].items():
            libc = maps.LIBC if src == "guest" else []
            expected = [reference[0], "build", str(bench.HERE / f"{src}.xlls"), *imports, *libc,
                        "-O3", *flags, "--emit=obj", "-o", str(folder / f"{arm}-{src}.o"),
                        *("--clang-arg=" + arg for arg in backend), "--verbose"]
            # Assembly evidence belongs exclusively to the other placement modes.
            if "assembly" in info or info["compiler"] != dict(builds["default"][src]["compiler"], xllc=expected):
                raise ValueError(f"unexpected {arm} {src} compiler inputs")


def metadata(data):
    """Bind the schedule to the recorded host, compiler flags, fixtures and controls."""
    # Reports from the original placement workflow had no mode field.
    mode = data.get("mode", "placement")
    drivers = {src for src, _ in maps.DRIVERS}
    builds = data.get("builds", {})
    isa, backend, rustflags = target(mode, data.get("arch"))
    if (mode not in MODES or data.get("os") != "Linux"
            or data.get("isa") != isa or data.get("rustflags") != rustflags
            or data.get("pvm_fusion") is not False
            or data.get("excluded") != ([] if mode in FULL else sorted(EXCLUDED))
            or set(builds) != set(MODES[mode]) or any(set(b) != drivers for b in builds.values())
            or set(data.get("addresses", {})) != drivers or data.get("fixture") != maps.digest(bench.FIXTURE)
            or set(data.get("fixtures", {})) != set(guests.CASES)
            or any(not re.fullmatch("[0-9a-f]{64}", h) for h in data["fixtures"].values())):
        raise ValueError("unexpected dispatch metadata")
    # Require distinct measured links for each bridge and checked compiler arguments.
    for src in drivers:
        validate_addresses(data["addresses"][src], mode)
        # Only the generated controls have assembly digests.
        for key in (("object", "binary") if mode in ENTRY_MODES else ("object", "binary", "assembly")):
            arms = MODES[mode] if key != "assembly" else [a for a in MODES[mode] if a not in ("default", "direct-next")]
            hashes = {builds[a][src].get(key, "") for a in arms}
            if len(hashes) != len(arms) or any(not re.fullmatch("[0-9a-f]{64}", h) for h in hashes):
                raise ValueError(f"unexpected {src} {key} identities")
        args = builds["default"][src]["compiler"]
        # Keep the checked control unfused and at the native benchmark target.
        if (any(opt.startswith("-D") for opt in args["xllc"])
                or [x for x in args["clang"] if x.startswith(("-O", "-m"))] !=
                ["-O3", *backend]):
            raise ValueError("unexpected default build")
    # Reconstruct the ordinary object command independently of the direct control.
    if mode in ENTRY_MODES:
        validate_entry_builds(builds, mode, backend)
    # Check the production direct-next build in every experiment that uses it.
    if "direct-next" in MODES[mode]:
        _, variants = maps.EXPERIMENTS["direct-next"]
        maps.check_builds({a: builds[a] for a in variants}, variants, False)
    return mode


def summary(data):
    """Derive all contrasts from the same eight rounds and retain paired wins."""
    bench.validate_protocol(data)
    mode = metadata(data)
    arms = MODES[mode]
    cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
    # Verify both manifests and the exact schedule before calculating ratios.
    for source, expected in (("perf", cases), ("guest", guests.CASES)):
        bench.validate_ordered(data[source], schedule(arms))
        if data[source]["cases"] != expected:
            raise ValueError(f"unexpected {source} workloads")
    lines = [f"## Ragnaröx dispatch {mode}", "", f"{data['revision']} · {data['cpu']} · {data['isa'] or data['arch']}", ""]
    # Describe the original controls separately from the checked padding experiment.
    if mode == "placement":
        lines.append("76 guarded sites in each placement control. Direct-next covers all 82 sites.")
    # The source experiment leaves instruction selection and layout to the compiler.
    elif mode in CHECKED_MODES:
        boundary = CHECKED_MODES[mode][arms[1]]
        lines.append(f"82 verified entries per bridge. Checked dispatch at 16 and {boundary} bytes, eight alternating pairs.")
    # The earlier entry mode also includes direct dispatch.
    elif mode == "entry":
        lines.append("82 verified entries per bridge. Checked and direct-next use 16-byte alignment. "
                     "entry32 and entry64 request 32 and 64 bytes on direct-next.")
    # Count the trailing bytes added to the direct handlers.
    elif mode in PACKING_MODES:
        lines.extend(["82 handlers per bridge. Only unexecuted trailing padding changes across the direct builds.",
                      "", "| Bridge | Arm | Added bytes | Padded handlers |", "| --- | --- | ---: | ---: |"])
        # Report added bytes separately for each bridge.
        for src, rows in data["addresses"].items():
            # Include the two unmodified controls in the totals.
            for arm in arms:
                pads = [row[arm]["padding"] for row in rows.values()]
                lines.append(f"| {src} | {arm} | {sum(pads)} | {sum(bool(n) for n in pads)} |")
        lines.append("")
    # Checked jump alignment divides a fixed budget around each jump.
    else:
        lines.extend(["76 sites per bridge, 32 NOP bytes per site. Totals below count bytes before and after the jump.",
                      "", "| Bridge | Arm | Before | After | Zero bytes before |", "| --- | --- | ---: | ---: | ---: |"])
        # Sum the static byte counts for each independently linked driver.
        for src, rows in data["addresses"].items():
            for arm in ALIGN:
                before = [r["padding"][arm][0] for r in rows.values()]
                lines.append(f"| {src} | {arm} | {sum(before)} | {32 * len(rows) - sum(before)} | {before.count(0)} |")
        lines.append("")
    lines.append("Median wall µs, second/first ratio and rounds with a faster second arm. Lower ratios are faster.")
    # Pair observations within each case and round without timing another process.
    for first, second in combinations(arms, 2):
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=ENTRY_MODES, default="entry")
    mode = parser.parse_args().mode
    arms = MODES[mode]
    out = bench.OUT.with_name(mode)
    # Require the same clean host and ISA as the native comparison workflow.
    isa, backend, rustflags = target(mode, platform.machine())
    if platform.system() != "Linux" or bench.output("git", "status", "--porcelain"):
        raise ValueError("expected a clean native Linux checkout")
    out.mkdir(parents=True, exist_ok=True)
    # A failed run must leave no stale reports.
    for name in ("summary.md", "results.json"):
        (out / name).unlink(missing_ok=True)
    revision = bench.output("git", "rev-parse", "HEAD")
    cargo = out.parent.resolve() / "cargo-home"
    env = dict(os.environ, XLLC="build/xllc", PVM_FUSION="0", RX_BENCH_ISA=isa, RX_BENCH_OPT="O3",
               CARGO_HOME=str(cargo), CARGO_TARGET_DIR=str(out.resolve() / "target"),
               RUSTFLAGS=rustflags)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    _, variants = maps.EXPERIMENTS["direct-next"]
    # Checked comparisons start with the ordinary unfused build alone.
    if "direct-next" not in arms:
        variants = {"default": ()}
    builds = {arm: {src: maps.build(arm, src, ex, env, out, flags) for src, ex in maps.DRIVERS}
              for arm, flags in variants.items()}
    # Check the ordinary direct build when present.
    if "direct-next" in arms:
        maps.check_builds(builds, variants, False)
    # Inspect the ordinary links only after all source-only builds finish.
    entry_builds(builds, env, out, mode)
    addresses = {src: entries(src, builds, out, backend) for src, _ in maps.DRIVERS}
    folder, paths, fixtures, cases = maps.prepare_inputs(out, cargo, "default")
    data = dict(mode=mode, schema=bench.SCHEMA, windows=bench.INDICES, revision=revision, cpu=bench.cpu_model(),
                arch=platform.machine(), os=platform.system(), isa=isa,
                compiler=bench.output(env["XLLC"], "--version"), rust=bench.output("rustc", "--version"),
                rustflags=env["RUSTFLAGS"], pvm_fusion=False, builds=builds, addresses=addresses,
                excluded=[],
                fixtures=fixtures, fixture=maps.digest(bench.FIXTURE))
    metadata(data)
    # Time only uninstrumented drivers. Each sample checks its result.
    for src, inputs in (("perf", cases), ("guest", guests.CASES)):
        data[src] = maps.ordered_series(src, inputs, folder, out, schedule(arms))
        # Verify the exact drivers after the last launch for this group.
        for arm in arms:
            if maps.digest(out / f"{arm}-{src}") != builds[arm][src]["binary"]:
                raise ValueError("driver changed")
    # Keep the checked identities bound to the entire measurement.
    if (fixtures != {case: maps.digest(path) for case, path in paths.items()}
            or bench.output("git", "rev-parse", "HEAD") != revision or bench.output("git", "status", "--porcelain")):
        raise ValueError("inputs changed")
    text = summary(data)
    (out / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    (out / "summary.md").write_text(text)


if __name__ == "__main__":
    main()
