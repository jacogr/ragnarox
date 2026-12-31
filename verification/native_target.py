# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Match the project targets for source-built benchmark participants."""

import json
import platform
import subprocess
import sys

X86_TARGET = "x86-64-v3"
ARM_TARGET = "armv8.2-a+sha3"
# Stable rustc features corresponding to Clang's Armv8.2-A + SHA3 target.
ARM_FEATURES = "+crc,+dpb,+lor,+lse,+pan,+ras,+rdm,+sha2,+sha3,+vh"


def native_isa(machine, system):
    """Select a static baseline independently of runtime CPU capabilities."""
    # Mirror the two Linux groups while keeping Darwin defaults.
    if machine not in ("x86_64", "arm64", "aarch64"):
        raise ValueError(f"unsupported benchmark architecture {machine}")
    # Only Linux has project machine groups for the benchmark to mirror.
    if system != "Linux":
        return None
    return X86_TARGET if machine == "x86_64" else ARM_TARGET


def target_info(isa):
    """Keep x86 CPU levels separate from ARM architecture extensions."""
    # rustc takes an ARM CPU name and individual features, not a Clang march string.
    if isa == ARM_TARGET:
        return dict(march=isa, mtune="generic", rust_cpu="generic", rust_features=ARM_FEATURES)
    return dict(march=isa, mtune="generic", rust_cpu=isa)


def rust_flags(target):
    """Apply the same code generation options to Cargo and all dependencies."""
    flags = ["-C", "target-cpu=" + target["rust_cpu"]]
    # Historical x86-64 reports specify a CPU alone.
    if "rust_features" in target:
        flags.extend(["-C", "target-feature=" + target["rust_features"]])
    return flags


def targets(machine, system=None):
    """Return Clang and Rust options for the ordinary native benchmarks."""
    isa = native_isa(machine, system or platform.system())
    # Both Darwin architectures retain their compiler defaults.
    if not isa:
        return [], []
    return ["-march=" + isa, "-mtune=generic"], rust_flags(target_info(isa))


def build_bridge(root, source, flags, obj, cpu, *, env=None):
    """Check the backend CPU options before recording or timing a crypto bridge."""
    result = subprocess.run([root / "tools/native-xllc", "build", source, *flags, "--verbose", "-o", obj],
                            cwd=root, env=env, text=True, stderr=subprocess.PIPE)
    sys.stderr.write(result.stderr)
    result.check_returncode()
    stages = [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]
    argv, = [stage["argv"] for stage in stages if stage["stage"] == "compile"]
    actual = [arg for arg in argv if arg.startswith(("-march=", "-mtune=", "-mcpu="))]
    # A missing or extra CPU option would mislabel the result.
    if actual != cpu:
        raise ValueError(f"expected Clang options {cpu}, got {actual}")
    return flags + ["--clang-arg=" + flag for flag in actual]
