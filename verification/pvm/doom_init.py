# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Manual Linux x86-64 comparison of the three merged versions in #154."""

from contextlib import chdir
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

import bench
import guests

REVISIONS = (
    "986cc49c73a510c9529d621b88ea7f39d482dc9a",
    "76cfaa333f31fcbe9f8b8aff5848db6a37816bc1",
    "00e037e9071a4b048351d28185cf7e3c75024cf9",
)
POLKAVM = "acff91f0df4494b576471feb0c031066ab7406df"
ROOT = Path.cwd()
OUT = ROOT / "build/verification/pvm/doom"
LLVM = Path(os.environ.get("LLVM_BIN", "/usr/lib/llvm-21/bin"))
HANDLERS = ("host.loop", "thread.run", "thread.dispatch", "thread.debit", "thread.sum",
            "thread.right.word", "thread.ne", "thread.add.word", "thread.les", "thread.left",
            "thread.right", "thread.lts.reg")


def symbols(binary):
    """Read ELF symbol values and sizes, ignoring unallocated references."""
    lines = bench.output(LLVM / "llvm-nm", "-S", "--defined-only", binary).splitlines()
    result = {}
    # Keep local handler labels alongside exported anchors.
    for line in lines:
        fields = line.split(maxsplit=3)
        # Only text symbols with an address and size describe executable code.
        if len(fields) == 4 and fields[2] in ("T", "t"):
            result[fields[3]] = (int(fields[0], 16), int(fields[1], 16))
    return result


def layout(compiler, folder, binary):
    """Retain local labels in an unlinked copy and verify its text before using offsets."""
    ir = folder / "guest.ll"
    named = folder / "named.o"
    subprocess.run([compiler, "expand", "verification/pvm/guest.xlls", "--no-config", "-I", "rx-pvm=pvm",
                    "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                    "-I", "llvm=vendor/xllc-bindings/bindings/llvm",
                    "-I", "vendor/xllc-bindings/bindings/libc", "-o", ir], check=True)
    subprocess.run([LLVM / "clang", "-O2", "-Wa,-L", "-c", ir, "-o", named], check=True)
    # Compare code separately from symbol tables and object metadata.
    for stem in ("guest", "named"):
        subprocess.run([LLVM / "llvm-objcopy", "--dump-section", f".text={folder}/{stem}.text",
                        folder / f"{stem}.o", folder / "copy.o"], check=True)
    # A different instruction stream invalidates every inferred offset.
    if (folder / "guest.text").read_bytes() != (folder / "named.text").read_bytes():
        raise ValueError("local labels do not describe the measured guest object")

    local, linked = symbols(named), symbols(binary)
    # The linker moves the guest text as a unit. Check exported anchors on both sides.
    base = linked["rx_guest_prepare"][0] - local["rx_guest_prepare"][0]
    end = local["bits.at"][0]
    # The exported symbol past the handlers must show the same displacement.
    if linked["bits.at"][0] - end != base:
        raise ValueError("guest text moved relative to its anchors")
    addresses = {}
    with (OUT / f"{folder.name}.asm").open("w") as report:
        # Limit disassembly to the dispatch paths, charge and eight hot operations.
        for name in HANDLERS:
            # Older builds inline dispatch into host.loop and thread.run.
            if name == "thread.dispatch" and ".Lthread.dispatch" not in local:
                continue
            offset, size = local[".L" + name]
            # Reject missing extents and ranges beyond the second anchor.
            if size == 0 or offset + size > end:
                raise ValueError(f"unanchored guest function {name}")
            start = base + offset
            addresses[name] = dict(address=hex(start), offset=hex(offset), size=size)
            print(f"\n{name} at {start:#x}", file=report)
            print(bench.output(LLVM / "llvm-objdump", "-d", "--no-show-raw-insn",
                               f"--start-address={start}", f"--stop-address={start + size}",
                               binary), file=report)
    return addresses


def counters(binary, inputs):
    """Optional second process. Counts cover both engines and the entire guest suite."""
    events = "cycles:u,instructions:u,branches:u,branch-misses:u"
    # The standard runner may omit the counter tools.
    if not shutil.which("perf"):
        return "perf unavailable"
    command = ["perf", "stat", "-x,", "-e", events, "--"]
    probe = subprocess.run([*command, "true"], capture_output=True, text=True)
    # Unsupported events and denied access leave the timing results usable.
    if probe.returncode or "<not " in probe.stderr:
        return "user counters unavailable"
    run = subprocess.run([*command, binary], cwd=inputs, capture_output=True, text=True, timeout=3300)
    run.check_returncode()
    guests.parse(run.stdout.splitlines())
    return [line for line in run.stderr.splitlines() if any(e in line for e in events.split(","))]


def main():
    """Build the same checked driver against each immutable interpreter in one job."""
    # The symbol checks and disassembly target Linux x86-64 ELF.
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("requires Linux x86-64")
    OUT.mkdir(parents=True, exist_ok=True)
    compiler = ROOT / "build/xllc"
    # Keep the original driver and verify that the dependency pins still match.
    subprocess.run(["git", "diff", "--exit-code", "--quiet", REVISIONS[0], "HEAD", "--",
                    "vendor", "verification/pvm/reference/Cargo.lock"], check=True)
    lock = bench.HERE / "reference/Cargo.lock"
    data = dict(cpu=bench.cpu_model(), kernel=platform.release(), arch=platform.machine(),
                run=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
                revision=bench.output("git", "rev-parse", "HEAD"), polkavm=POLKAVM,
                compiler=bench.output(compiler, "--version"), clang=bench.output(LLVM / "clang", "--version"),
                cargo=bench.output("cargo", "--version"), rust=bench.output("rustc", "-Vv"),
                lock=hashlib.sha256(lock.read_bytes()).hexdigest(), assets=guests.DOOM,
                first_engine=["rx", "polkavm"] * 6 + ["rx"], builds=[])
    summary = [f"## DOOM initialization on {data['cpu']}", "", data["compiler"], "",
               "Elapsed microseconds per call. RX/PolkaVM divides Ragnaröx time by PolkaVM time.",
               "Cold uses call 1. Reused uses the median of calls 4–13.", ""]
    # Keep all three builds on this runner in merge order.
    for revision in REVISIONS:
        # Keep the verified driver, dependency pins and vendor trees common to all builds.
        subprocess.run(["git", "diff", "--exit-code", "--quiet", revision, REVISIONS[0], "--",
                        "vendor", "verification/pvm/reference", "verification/pvm/guests.py"], check=True)
        # These historical interpreters share the bridge before external PC storage.
        bridge = "verification/pvm/guest.xlls"
        subprocess.run(["git", "diff", "--exit-code", "--quiet", REVISIONS[0], revision,
                        "--", bridge], check=True)
        folder = OUT / revision[:7]
        folder.mkdir()
        archive = subprocess.check_output(["git", "archive", revision, "pvm", "codecs", bridge,
                                           "verification/pvm/reference"])
        subprocess.run(["tar", "-xf", "-"], cwd=folder, input=archive, check=True)
        # Resolve the original import roots without copying the shared dependencies.
        (folder / "vendor").symlink_to(ROOT / "vendor", target_is_directory=True)
        here = folder / "verification/pvm"
        # Recheck the same cached fixtures on each pass through the guest driver.
        if data["builds"]:
            shutil.copytree(OUT / REVISIONS[0][:7] / "guests", folder / "guests")
        with chdir(folder):
            measured = guests.measure(compiler, here, folder, POLKAVM)
            binary = folder / "target/release/examples/guests"
            addresses = layout(compiler, folder, binary)
        samples = {key: {"doom-init": cases["doom-init"]} for key, cases in measured["rounds"][0].items()}
        build = dict(revision=revision, cases=["doom-init"], rounds=[samples], linked=addresses,
                     sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        data["builds"].append(build)
        summary.extend([f"### {revision[:7]}", "", *bench.rows(build, (("Cold", slice(0, 1)), ("Reused", slice(3, 13)))), ""])
    labels = [revision[:7] for revision in REVISIONS]
    summary.extend(["### Linked guest addresses before relocation", "",
                    "| Function | " + " | ".join(labels) + " |", "|---|---:|---:|---:|"])
    # Keep function rows in the same order as the assembly excerpts.
    for name in HANDLERS:
        values = [b["linked"][name]["address"] if name in b["linked"] else "—"
                  for b in data["builds"]]
        summary.append("| " + " | ".join([name, *values]) + " |")
    # Finish every timed pair before starting any optional counter process.
    for build in data["builds"]:
        folder = OUT / build["revision"][:7]
        build["suite_counters"] = counters(folder / "target/release/examples/guests", folder / "guests")
    (OUT / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    (OUT / "summary.md").write_text("\n".join(summary))


# Importing report helpers must never start a measurement.
if __name__ == "__main__":
    main()
