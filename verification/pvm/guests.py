# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prepare immutable inputs and check the complete compiled guest sample stream."""

import hashlib
import os
import subprocess
from pathlib import Path

REVISION = "9f14fa22954fa2b0d755dae2f731d9084982a26a"
SOURCE = f"https://raw.githubusercontent.com/jacogr/ragnarok/{REVISION}/tests/fixtures"
CONTENTS = "https://api.github.com/repos/jacogr/ragnarok/contents/tests/fixtures"
BLOBS = {
    "pvm-guests/minimal.polkavm": "dc14d67a05a7f34cb606e9e5cc19d7758259f44ae91e1e4c046fc72852f59a86",
    "pvm-guests/memset.polkavm": "7f65561fbcbec23b6ea1a991013875782fad7e9a3d97262e8ef41451d5b80f10",
    "pvm-sieve/sieve.polkavm": "70519567c4eb3eb0c04ff27b819cc25b95beadfe970d714d45a50aba7f2de43d",
    "pvm-pinky/pinky.polkavm": "9976f59732625268d8eb2dc3d159932176af4f898bdc0c3b07ad0079ef2f7d09",
}
DOOM = {
    "examples/doom/roms/doom1.wad": "1d7d43be501e67d927e415e0b8f3e29c3bf33075e859721816f652a526cac771",
    "test-data/doom_64.elf.zst": "087216d20b4396fd5cbdd7bd07cceb4f371eb7bc27f546c1b2e21396fa4c4acb",
    "test-data/doom_01320.tga.zst": "f7e9b52b8ba99a5054fa1cfc848047b42aec459bc0e404b991b21563538812ac",
}
CASES = ["minimal-1000", "minimal-100000", "memset-1000", "memset-100000",
         "sieve-1000", "sieve-10000", "sieve-100000", "pinky", "sieve-10000000",
         "doom-init", "doom-tick"]


def prepare(folder, cargo, revision):
    """Reuse the pinned Cargo checkout and fetch only the four checked guest blobs."""
    folder.mkdir(parents=True, exist_ok=True)
    # A cached fixture must pass the same checksum as a fresh download.
    for path, digest in BLOBS.items():
        dest = folder / Path(path).name
        # Download into a temporary file so a failed request cannot poison the cache.
        if not dest.exists() or hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
            tmp = dest.with_suffix(".part")
            curl = ["curl", "-fsSL", "--retry", "4", "--max-time", "120", "-o", tmp]
            try:
                subprocess.run([*curl, f"{SOURCE}/{path}"], check=True)
            except subprocess.CalledProcessError:
                # The raw host can remain unavailable across all retries.
                subprocess.run([*curl, "-H", "Accept: application/vnd.github.raw+json",
                                f"{CONTENTS}/{path}?ref={REVISION}"], check=True)
            # Never admit a guest on the strength of the filename alone.
            if hashlib.sha256(tmp.read_bytes()).hexdigest() != digest:
                raise ValueError(f"wrong guest hash for {path}")
            tmp.replace(dest)
    # Cargo abbreviates git revisions. The asset digests bind the exact bytes.
    root = next((cargo / "git/checkouts").glob(f"polkavm-*/{revision[:7]}*"))
    # Verify both compressed inputs and the unmodified shareware WAD.
    for path, digest in DOOM.items():
        data = (root / path).read_bytes()
        # Decompression and linking happen only after input validation.
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"wrong DOOM hash for {path}")
    (folder / "doom1.wad").write_bytes((root / "examples/doom/roms/doom1.wad").read_bytes())
    # Keep generated files under build, never in the dependency checkout.
    for src, dst in [("doom_64.elf.zst", "doom.elf"), ("doom_01320.tga.zst", "golden.tga")]:
        subprocess.run(["zstd", "-qdf", root / "test-data" / src, "-o", folder / dst], check=True)


def parse(lines):
    """Reject missing, reordered or duplicate engine calls before calculating ratios."""
    samples = {"rx": {}, "polkavm": {}}
    stream = iter(lines)
    # Each case owns a separate retained instance for each interpreter.
    for case in CASES:
        samples["rx"][case] = []
        samples["polkavm"][case] = []
        # One cold call and two more warmups precede ten reused measurements.
        for i in range(13):
            # Alternating within each pair balances first position for measured reuse.
            for engine in (("polkavm", "rx") if i % 2 else ("rx", "polkavm")):
                backend, name, index, cpu, wall = next(stream, "").split(",")
                # A quantized CPU clock can read zero on a valid short invocation.
                if (backend, name, int(index)) != (engine, case, i) or int(cpu) < 0 or int(wall) <= 0:
                    raise ValueError(f"invalid {engine} {case} sample {i}")
                samples[engine][case].append(dict(cpu_ns=int(cpu), wall_ns=int(wall)))
    # An unexpected trailing workload would otherwise escape the report.
    if next(stream, None) is not None:
        raise ValueError("unexpected guest samples")
    return samples


def build(compiler, here, out, revision, *, options=()):
    """Use a separate link to avoid duplicating the exported PVM symbols."""
    obj = out.resolve() / "guest.o"
    cargo = out.parent.resolve() / "cargo-home"
    folder = out / "guests"
    subprocess.run([compiler, "build", here / "guest.xlls", *options, "-I", "rx-pvm=pvm",
                    "-I", "rx-codecs=codecs", "-I", "lib=vendor/xllc-lib/lib",
                    "-I", "llvm=vendor/xllc-bindings/bindings/llvm",
                    "-I", "vendor/xllc-bindings/bindings/libc", "--emit=obj", "-O2", "-o", obj], check=True)
    env = dict(os.environ, PVM_BRIDGE=str(obj), CARGO_HOME=str(cargo),
               CARGO_TARGET_DIR=str(out.resolve() / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked", "--example", "guests",
                    "--features", "polkavm-linker", "--manifest-path", here / "reference/Cargo.toml"],
                   env=env, check=True)
    prepare(folder, cargo, revision)
    binary = out.resolve() / "target/release/examples/guests"
    return binary, folder


def measure(compiler, here, out, revision):
    """Preserve the historical DOOM comparison's original 13-call protocol."""
    # Historical DOOM revisions predate project machine defaults.
    binary, folder = build(compiler, here, out, revision, options=("--no-config",))
    lines = subprocess.check_output([binary], cwd=folder, text=True, timeout=3300).splitlines()
    return dict(cases=CASES, rounds=[parse(lines)], assets={**BLOBS, **DOOM}, warmup_ticks=1320)
