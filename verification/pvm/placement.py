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
from bench_compiler import flags as target_flags

ARMS = ("default", "nop", "early", "direct-next")
ALIGN = {"padded": 1, "align16": 16, "align32": 32}
PACKING = ("default", "direct-next", "restored", "plus16")
SLOTS = {"slot32": 32, "slot64": 64}
PACKING_MODES = {"packing": PACKING, "slots": ("default", "direct-next", *SLOTS)}
ENTRY = {"default": 16, "direct-next": 16, "entry32": 32, "entry64": 64}
CHECKED_MODES = {"checked": {"default": 16, "checked32": 32}, "checked64": {"default": 16, "checked64": 64}}
ENTRY_MODES = {"entry": ENTRY, **CHECKED_MODES}
MODES = {"placement": ARMS, "alignment": ("default", *ALIGN), **PACKING_MODES,
         **{mode: tuple(arms) for mode, arms in ENTRY_MODES.items()}}
FULL = (*PACKING_MODES, *ENTRY_MODES)
EXCLUDED = {"thread.div.u.word", "thread.div.s.word", "thread.div.u", "thread.div.s",
            "thread.rem.u", "thread.rem.s"}
# Read-only signatures for the emitted compare, short jump, loads and indirect jump.
GUARD = bytes.fromhex("48 39 b7 c8 00 00 00 76 0d")
TAIL = bytes.fromhex("48 8b 87 d0 00 00 00 48 8b 04 f0 ff e0")
NOP = bytes.fromhex("66 0f 1f 84 00 00 00 00 00")
WINDOW = {"default": GUARD + TAIL, "nop": NOP + TAIL, "early": TAIL + NOP}

# A short jbe must skip both loads, the jump and all 32 bytes of padding.
CHECKED = GUARD[:-1] + bytes([len(TAIL) + 32]) + TAIL[:-2]
# LLVM .nops with a nine-byte limit emits full NOPs followed by a remainder.
REMAINDER = tuple(bytes.fromhex(x) for x in (
    "", "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000", "0f1f8000000000", "0f1f840000000000"))


def nops(count):
    """Check the exact assembler encoding, including partial NOPs."""
    return NOP * (count // 9) + REMAINDER[count % 9]


def padded(before):
    """Expected bytes for a checked dispatch with padding around the jump alone."""
    return CHECKED + nops(before) + TAIL[-2:] + nops(32 - before)


def sites():
    """Limit both placement controls to the same single-exit ready callers."""
    source = Path("pvm/interpreter.xlls").read_text()
    functions = re.finditer(r"^define private %Target @(thread\.[\w.]+)\(.*?^}", source, re.M | re.S)
    names = {m[1] for m in functions if "musttail call i32 @thread.ready(" in m[0]}
    # Any change in the candidate population requires a fresh inspection.
    if len(names) != 82 or not EXCLUDED <= names:
        raise ValueError("unexpected direct dispatch sites")
    return sorted(names - EXCLUDED)


def control(assembly, names, early=False, *, padding=None):
    """Edit compiler-emitted assembly only, leaving labels and both loads intact."""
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
        # Split a fixed budget around just the indirect jump, before the guard target.
        if padding is not None:
            before = padding[name]
            prefix = f"\t.nops {before}, 9\n" if before else ""
            lines[jump[0]] = prefix + lines[jump[0]] + f"\t.nops {32 - before}, 9\n"
            continue
        lines[cmp[0]] = lines[branch[0]] = ""
        lines[jump[0] if early else cmp[0]] += "\t.nops 9\n"
    return "".join(lines)


def verify(reference, actual, offsets, arm, *, padding=None):
    """Compare every text byte and check both the opcode and position of each tail."""
    cursor = 0
    # Walk in address order so gaps, adjacent functions and the suffix are checked too.
    for at in sorted(offsets):
        original = WINDOW["default"] if padding is None else padded(0)
        expected = WINDOW[arm] if padding is None else padded(padding[at])
        end = at + len(original)
        if (at < cursor or reference[cursor:at] != actual[cursor:at]
                or reference[at:end] != original or actual[at:end] != expected):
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


def emit(original, compiler):
    """Reproduce the measured compiler invocation with assembly output."""
    asm = original.with_suffix(".s")
    args = compiler["xllc"].copy()
    args[args.index("--emit=obj")] = "--emit=asm"
    args[args.index("-o") + 1] = str(asm)
    args.remove("--verbose")
    subprocess.run(args, check=True)
    clang = [compiler["clang"][0], "-march=x86-64-v3", "-mtune=generic", "-c"]
    return asm.read_text(), clang


def inspect_link(original, source, clang, out):
    """Match private function symbols to the measured object and its linked text."""
    asm = original.with_suffix(".s")
    named = out / "named.o"
    subprocess.run([*clang, "-Wa,-L", asm, "-o", named], check=True)
    return inspect_named(original, source, named, out)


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


def controls(source, example, compiler, env, out, mode="placement"):
    """Assemble the requested controls and verify their objects and final linked text."""
    names = sites()
    original = out / f"default-{source}"
    assembly, clang = emit(original, compiler)
    local, code, base, vma, text = inspect_link(original, source, clang, out)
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
    # The alignment experiment retains the guard and derives offsets after linking.
    if mode == "alignment":
        return align_controls(source, example, clang, assembly, addresses, env, out)
    builds = {}
    # The assembler writes fresh objects. Never edit a driver or object in place.
    for arm in ("nop", "early"):
        dest = out / f"{arm}-{source}"
        path, obj = dest.with_suffix(".s"), dest.with_suffix(".o")
        path.write_text(control(assembly, names, arm == "early"))
        subprocess.run([*clang, path, "-o", obj], check=True)
        verify(code, linked.text_section(obj, out), offsets, arm)
        maps.link(dest, example, env, out)
        # Compare linked virtual addresses, independent of the runtime ASLR slide.
        if layout(dest, source, local) != (base, vma):
            raise ValueError("changed linked placement")
        verify(text, linked.text_section(dest, out), [base + x - vma for x in offsets], arm)
        builds[arm] = dict(assembly=maps.digest(path), object=maps.digest(obj), binary=maps.digest(dest))
    return builds, addresses


def align_controls(source, example, clang, assembly, original, env, out):
    """Link the padded control first, then use its actual addresses to split the NOPs."""
    builds, rows = {}, {}
    # Only the first link can change handler placement relative to the ordinary build.
    for arm, boundary in ALIGN.items():
        dest = out / f"{arm}-{source}"
        path, obj = dest.with_suffix(".s"), dest.with_suffix(".o")
        splits = {name: (-rows[name]["padded"]) % boundary if rows else 0 for name in original}
        path.write_text(control(assembly, original, padding=splits))
        named = out / "named.o"
        subprocess.run([*clang, "-Wa,-L", path, "-o", named], check=True)
        subprocess.run([*clang, path, "-o", obj], check=True)
        local = symbols(named)
        code = linked.text_section(obj, out)
        # Bind private handler offsets to the exact code linked into the driver.
        if code != linked.text_section(named, out):
            raise ValueError(f"{arm} symbol companion differs")
        maps.link(dest, example, env, out)
        base, vma = layout(dest, source, local)
        text = linked.text_section(dest, out)
        offsets = {}
        # Check each entry and the complete checked tail at its final virtual address.
        for name, before in splits.items():
            start, size = local[".L" + name]
            entry = base + start
            body = code[start:start + size]
            window = padded(before)
            if (body.count(window) != 1 or text[entry - vma:entry - vma + size] != body
                    or start < local[f"rx_{source}_prepare"][0] or start + size > local["bits.at"][0]):
                raise ValueError(f"{arm} unexpected checked handler {name}")
            at = start + body.index(window)
            guard = base + at
            jump = guard + len(CHECKED) + before
            offsets[at] = before
            # Keep the original entry and jump for the normal comparison.
            if arm == "padded":
                rows[name] = dict(default_entry=original[name]["entry"], default=original[name]["default"],
                                  entry=entry, guard=guard, loads=[guard + len(GUARD), guard + len(GUARD) + 7],
                                  padding={})
            row = rows[name]
            # A shifted entry or guard would also move the two fixed loads.
            if (entry, guard) != (row["entry"], row["guard"]) or jump % boundary:
                raise ValueError(f"{arm} changed placement for {name}")
            row[arm] = jump
            row["padding"][arm] = [before, 32 - before]
        # Check the whole object and linked text outside the exact padding windows.
        if arm == "padded":
            reference = code, text, base, vma
        if reference[2:] != (base, vma) or len(offsets) != 76:
            raise ValueError("inconsistent padded layout")
        verify(reference[0], code, offsets, arm, padding=offsets)
        linked_offsets = {base + at - vma: n for at, n in offsets.items()}
        verify(reference[1], text, linked_offsets, arm, padding=linked_offsets)
        builds[arm] = dict(assembly=maps.digest(path), object=maps.digest(obj), binary=maps.digest(dest))
    return builds, rows


def trailing(assembly, pads):
    """Place NOPs outside each function, before the next alignment directive."""
    lines = assembly.splitlines(keepends=True)
    labels = {line.partition(":")[0]: i for i, line in enumerate(lines) if line.startswith(".Lthread.")}
    # Include division and remainder. Their direct paths also end in a single jump.
    for name, count in pads.items():
        start = labels[".L" + name]
        end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith(".Lfunc_end"))
        last = lines[end - 1].split("#")[0].split()
        # Require the unconditional exit and its own complete function trailer.
        if (last != ["jmpq", "*%rax"] or lines[end + 1].split()[:2] != [".size", f".L{name},"]
                or lines[end + 2].strip() != ".cfi_endproc" or count < 0 or count % 16):
            raise ValueError(f"unexpected packing boundary for {name}")
        # A handler that already has the checked spacing needs no directive.
        if count:
            lines[end + 2] += f"\t.nops {count}, 9\n"
    return "".join(lines)


def extra_padding(arm, row):
    """Count only bytes beyond the existing direct span, which already includes alignment."""
    direct = row["direct-next"]
    # Round the body length independently of the entry or jump address.
    if arm in SLOTS:
        quantum = SLOTS[arm]
        slot = (direct["size"] + quantum - 1) // quantum * quantum
        return slot - direct["span"]
    return {"direct-next": 0, "plus16": 16, "restored": row["default"]["span"] - direct["span"]}[arm]


def packing(source, example, builds, env, out, arms):
    """Recover spacing from adjacent function symbols and verify every linked leaf."""
    rows = {name: {} for name in sorted(set(sites()) | EXCLUDED)}
    extra, bodies = {}, {}
    # Measure the ordinary builds first. Generate both variants from direct-next.
    for arm in arms:
        dest = out / f"{arm}-{source}"
        pads = dict.fromkeys(rows, 0)
        # Retain the direct assembly and its assembler flags for both padded arms.
        if arm in ("default", "direct-next"):
            assembly, clang = emit(dest, builds[arm][source]["compiler"])
        # Generate the two controls from that same direct build.
        else:
            # Include the following function even when it is outside the 82 sites.
            pads = {name: extra_padding(arm, row) for name, row in rows.items()}
            path, obj = dest.with_suffix(".s"), dest.with_suffix(".o")
            path.write_text(trailing(assembly, pads))
            subprocess.run([*clang, path, "-o", obj], check=True)
            maps.link(dest, example, env, out)
            extra[arm] = dict(assembly=maps.digest(path), object=maps.digest(obj), binary=maps.digest(dest))
        local, code, base, vma, text = inspect_link(dest, source, clang, out)
        functions = sorted((at, name) for name, (at, size) in local.items() if size)
        following = {name: (end - at, nxt) for (at, name), (end, nxt) in zip(functions, functions[1:])}
        # Verify the full instruction body and all requested padding after linking.
        for name, row in rows.items():
            label = ".L" + name
            start, size = local[label]
            span, nxt = following[label]
            body = code[start:start + size]
            pad = nops(pads[name])
            at = base + start - vma
            # Compare the complete handler and requested NOPs in both images.
            if (start < local[f"rx_{source}_prepare"][0] or start + span > local["bits.at"][0]
                    or size + len(pad) > span or code[start + size:start + size + len(pad)] != pad
                    or text[at:at + size + len(pad)] != body + pad):
                raise ValueError(f"unverified {arm} handler {name}")
            # Only the checked arm has a different instruction stream.
            if arm == "direct-next":
                bodies[name] = body
            # The final indirect jump must precede all inserted bytes.
            if arm != "default" and (body != bodies[name] or not body.endswith(TAIL)):
                raise ValueError(f"changed direct instructions in {name}")
            row[arm] = dict(entry=base + start, offset=start, span=span, following=nxt, size=size,
                            padding=len(pad), sha256=hashlib.sha256(body).hexdigest())
    return extra, rows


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
    # Native Linux ARM64 uses the compiler defaults for both languages.
    if mode in CHECKED_MODES and arch == "aarch64":
        return "", [], ""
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
        subprocess.run([args[0], "expand", *inputs, "-o", ir], check=True)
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


def schedule(arms=ARMS):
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
                or row["loads"] != [guard + len(GUARD), guard + len(GUARD) + 7]
                or row["padded"] != guard + len(CHECKED) or set(row["padding"]) != set(ALIGN)):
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
    parser.add_argument("--mode", choices=MODES, default="placement")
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
    addresses = {}
    # Finish all source-only builds before compiling any inspection companions.
    if mode in ENTRY_MODES:
        entry_builds(builds, env, out, mode)
    # Locate handlers separately for the two bridges.
    for src, ex in maps.DRIVERS:
        # Entry alignment needs only read-only verification of the ordinary links.
        if mode in ENTRY_MODES:
            addresses[src] = entries(src, builds, out, backend)
            continue
        # Direct padding requires symbol spans from both ordinary builds.
        if mode in PACKING_MODES:
            extra, addresses[src] = packing(src, ex, builds, env, out, arms)
        # Guard controls use the ordinary checked build alone.
        else:
            extra, addresses[src] = controls(src, ex, builds["default"][src]["compiler"], env, out, mode)
        # Retain hashes for the generated controls alongside the normal builds.
        for arm, info in extra.items():
            builds.setdefault(arm, {})[src] = info
    folder, paths, fixtures, cases = maps.prepare_inputs(out, cargo, "default")
    data = dict(mode=mode, schema=bench.SCHEMA, windows=bench.INDICES, revision=revision, cpu=bench.cpu_model(),
                arch=platform.machine(), os=platform.system(), isa=isa,
                compiler=bench.output(env["XLLC"], "--version"), rust=bench.output("rustc", "--version"),
                rustflags=env["RUSTFLAGS"], pvm_fusion=False, builds=builds, addresses=addresses,
                excluded=[] if mode in FULL else sorted(EXCLUDED),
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
