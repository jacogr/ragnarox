# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Locate interpreter paths in the two original Linux benchmark links."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import bench
from doom_init import LLVM, symbols
from bench_compiler import FUSION, flags, fusion_enabled, machine_args

OUT = Path("build/verification/pvm/linked")
COMPILER = Path("build/xllc")
# Match register and indexed transfers, excluding direct and RIP-relative calls.
INDIRECT = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)"
                      r"(call|jmp)q?\s+\*(?:%|\((?!%rip))", re.M)
# Cover the retained bits loop and the frequent arithmetic and branch handlers.
PAIRS = {
    "debit": "charge_gas", "ltu": "branch_less_unsigned_imm",
    "pop64": "count_set_bits_64", "leading64": "count_leading_zero_bits_64",
    "trailing64": "count_trailing_zero_bits_64", "reverse": "reverse_byte_64",
    "rotr64": "rotate_right_64", "xor.reg": "xor", "add": "add_imm_64",
    "add.word": "add_imm_32", "sum": "add_64", "left": "shift_logical_left_imm_64",
    "right": "shift_logical_right_imm_64", "right.word": "shift_logical_right_imm_32",
    "ne": "branch_not_eq_imm", "les": "branch_less_or_equal_signed_imm",
    "lts.reg": "branch_less_signed",
}


def digest(path):
    """Hash the complete file, including ELF metadata for linked examples."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def text_section(path, scratch):
    """Give objcopy a separate output so it never rewrites the measured file."""
    raw = scratch / "section.bin"
    subprocess.run([LLVM / "llvm-objcopy", "--dump-section", f".text={raw}",
                    path, scratch / "copy.o"], check=True)
    return raw.read_bytes()


def companion(source, scratch, clang_flags=(), *, fusion=None):
    """Recover local labels from the same uninstrumented bridge used for timing."""
    bridge = bench.HERE / f"{source}.xlls"
    imports = ["-I", "rx-pvm=pvm", "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
               "-I", "llvm=vendor/xllc-bindings/bindings/llvm"]
    # Only the guest bridge imports the libc bindings.
    if source == "guest":
        imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
    # Match the fusion selection of the measured object.
    enabled = fusion_enabled() if fusion is None else fusion
    if enabled:
        imports.append(FUSION)
    ir, named = scratch / "bridge.ll", scratch / "named.o"
    # Select the same feature guards even on a lower ISA sweep pass.
    machine = machine_args(clang_flags)
    subprocess.run([COMPILER, "expand", bridge, *imports, *machine, "-o", ir], check=True)
    subprocess.run([LLVM / "clang", "-O3", *clang_flags, "-Wa,-L", "-c", ir, "-o", named], check=True)
    return named


def inspect(folder, example, out, scratch, clang_flags=(), *, memory=False):
    """Match the bridge between two exported anchors and verify linked hot bodies."""
    source = "guest" if example == "guests" else "perf"
    binary = folder / "target/release/examples" / example
    obj = folder / f"{source}.o"
    named = companion(source, scratch, clang_flags)
    code = text_section(obj, scratch)
    # A companion with different code cannot locate private functions.
    if text_section(named, scratch) != code:
        raise ValueError(f"{obj}: companion text differs")
    local, linked = symbols(named), symbols(binary)
    first, last = f"rx_{source}_prepare", "bits.at"
    base = linked[first][0] - local[first][0]
    # The second exported anchor must follow the handlers at the same displacement.
    if linked[last][0] - local[last][0] != base:
        raise ValueError(f"{binary}: inconsistent bridge displacement")
    section = bench.output(LLVM / "llvm-objdump", "-h", binary)
    vma = int(next(line.split()[3] for line in section.splitlines()
                   if line.split()[1:2] == [".text"]), 16)
    text = text_section(binary, scratch)
    report = dict(binary_sha256=digest(binary), object_sha256=digest(obj),
                  matched_text_sha256=hashlib.sha256(code).hexdigest(),
                  base=hex(base), anchors={k: hex(linked[k][0]) for k in (first, last)},
                  paths={})
    # Dispatch may be inlined into the entry loop or emitted separately.
    loops = ["thread.run", "thread.dispatch"]
    names = [f"thread.{name}" for name in PAIRS]
    # The synthetic two-page fixture uses indirect u64 operations on dynamic pages.
    if memory:
        names.extend(["thread.load64", "thread.store64"])
    paths = {}
    # Map the selected handlers and their callers from the companion.
    for name in names + loops:
        # Private labels carry a local prefix while internal names may survive.
        symbol = ".L" + name if ".L" + name in local else name
        # The inliner may remove a standalone dispatch.
        if symbol not in local and name == loops[1]:
            continue
        offset, size = local[symbol]
        # Private ranges must fit completely between the exported anchors.
        if offset < local[first][0] or not size or offset + size > local[last][0]:
            raise ValueError(f"{binary}: unanchored {name}")
        start = base + offset
        at = start - vma
        # The selected leaf handlers contain no linker relocations.
        if name in names and text[at:at + size] != code[offset:offset + size]:
            raise ValueError(f"{binary}: linked bytes differ for {name}")
        paths[name] = (start, size)

    # Read the non-debug PolkaVM symbols directly from this same release link.
    table = bench.output(LLVM / "llvm-nm", "-nSC", "--defined-only", binary)
    (out / f"{example}.symbols").write_text(table + "\n")
    rust = {"polkavm::interpreter::raw_handlers::" + op + "::<false>" for op in PAIRS.values()}
    dispatch = "<polkavm::interpreter::InterpretedInstance>::run_impl::<false>"
    rust.add(dispatch)
    # Select the dynamic specialization, excluding the standard guest memory path.
    if memory:
        rust.update(f"polkavm::interpreter::raw_handlers::{op}_indirect_u64::"
                    "<polkavm::interpreter::DynamicMemory, false>" for op in ("load", "store"))
        # Include out-of-line memory operations when the compiler emits them.
        for op in ("load", "store"):
            helper = ("<polkavm::interpreter::DynamicMemory as polkavm::interpreter::Memory>"
                      f"::{op}_impl::<u64, false>")
            # An inlined operation can leave no separate helper symbol.
            if helper in table:
                rust.add(helper)
    # Find release paths by name regardless of their order in the final link.
    for line in table.splitlines():
        fields = line.split(maxsplit=3)
        # Discard data and unrelated code, including debug handlers.
        if len(fields) == 4 and fields[2] in ("t", "T"):
            name = fields[3].split(" (.llvm.")[0]
            # Only the requested non-debug instantiations describe the measured handlers.
            if name in rust:
                paths[name] = (int(fields[0], 16), int(fields[1], 16))
    # A missing non-debug counterpart would leave an unpaired comparison.
    if rust - paths.keys():
        raise ValueError(f"{binary}: missing {rust - paths.keys()}")

    with (out / f"{example}.asm").open("w") as stream:
        # Disassemble the measured image at linked virtual addresses only.
        for name, (start, size) in paths.items():
            # Reject empty ranges and addresses outside the linked text section.
            if size <= 0 or start < vma or start + size > vma + len(text):
                raise ValueError(f"{binary}: invalid range for {name}")
            asm = bench.output(LLVM / "llvm-objdump", "-d", "-C",
                               f"--start-address={start}", f"--stop-address={start + size}", binary)
            print(f"\n{name} at {start:#x}\n{asm}", file=stream)
            calls, jumps = [], []
            # Keep handler tail jumps distinct from the initial entry call.
            for match in INDIRECT.finditer(asm):
                pc = int(match[1], 16)
                instruction = bytes.fromhex(match[2])
                offset = pc - base
                # Check the transfer itself even in a relocated function.
                if name not in rust and instruction != code[offset:offset + len(instruction)]:
                    raise ValueError(f"{binary}: indirect transfer differs at {pc:#x}")
                (calls if match[3] == "call" else jumps).append(hex(pc))
            entry = dict(address=hex(start), size=size, indirect_calls=calls, indirect_jumps=jumps)
            # Private bridge labels need object offsets to reconstruct their linked addresses.
            if name not in rust:
                entry.update(object_offset=hex(start - base), bytes_matched=name in names)
            report["paths"][name] = entry
    # The debit handler must continue directly to another published handler.
    if not report["paths"]["thread.debit"]["indirect_jumps"]:
        raise ValueError(f"{binary}: missing indirect debit tail jump")
    # Locate the initial entry call separately from the continuing handler chain.
    for candidates in (loops, [dispatch]):
        # A host callback alone cannot establish that the dispatch loop was located.
        if not any(report["paths"][n]["indirect_calls"] for n in candidates if n in paths):
            raise ValueError(f"{binary}: missing dispatch in {candidates}")
    return report


def main():
    """Publish only reports belonging to this checkout and this workflow attempt."""
    revision = bench.output("git", "rev-parse", "HEAD")
    folder = bench.OUT
    results = folder / "results.json"
    data = json.loads(results.read_text())
    expected = dict(revision=revision, dirty=False, dispatch="musttail", pvm_fusion=fusion_enabled(), schema=bench.SCHEMA, os="Linux", arch="x86_64",
                    target=bench.target_info(bench.X86_TARGET), optimization="O3",
                    cpu=bench.cpu_model(), compiler=bench.output(COMPILER, "--version"),
                    run_id=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"))
    # Never combine stale measurements with a new set of links.
    if any(data[key] != value for key, value in expected.items()):
        raise ValueError(f"{results}: unexpected benchmark metadata")
    out = OUT
    out.mkdir(parents=True)
    shutil.copyfile(results, out / results.name)
    report = dict(expected, polkavm=data["polkavm"], examples={})
    # Synthetic and compiled workloads use separately linked bridges.
    for example in ("perf", "guests"):
        # Keep all companion objects outside the artifact directory.
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            report["examples"][example] = inspect(
                folder, example, out, Path(tmp), flags(data["target"]["march"]),
                memory=example == "perf")
    (out / "offsets.json").write_text(json.dumps(report, indent=2) + "\n")
    sums = [f"{digest(path)}  {path.name}\n" for path in sorted(out.iterdir())]
    (out / "SHA256SUMS").write_text("".join(sums))


# Importing the inspector must leave existing measurements untouched.
if __name__ == "__main__":
    main()
