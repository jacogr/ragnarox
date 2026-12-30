# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check native wrapper selection without executing any optional instructions."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import bench


class SelectionTests(unittest.TestCase):
    def setUp(self):
        """Substitute only the kernel reports and compiler, keeping real wrapper logic."""
        (bench.ROOT / "build").mkdir(exist_ok=True)
        work = tempfile.TemporaryDirectory(dir=bench.ROOT / "build")
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.source = self.folder / "example.xlls"
        self.source.touch()
        scripts = {
            "uname": 'case "$1" in -m) echo "$ARCH";; -s) echo "$OS";; esac',
            "sysctl": 'case "$2" in *.FEAT_SHA3) echo "$SHA3";; *.FEAT_SHA512) echo "$SHA512";; esac',
            "od": 'printf "3 65536\\n16 %s\\n0 0\\n" "$CAPS"',
            "compiler": 'printf "%s\\n" "$@"',
        }
        # The fake compiler prints its exact argument vector without reading sources.
        for name, body in scripts.items():
            path = self.folder / name
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o755)

    def arguments(self, *args, command="build", root=None, **env):
        """Make simulated probes independent of the actual test machine."""
        settings = dict(PATH=f"{self.folder}:{os.environ['PATH']}", XLLC=str(self.folder / "compiler"),
                        ARCH="aarch64", OS="Linux", CAPS=str((1 << 17) | (1 << 21)), SHA3="1", SHA512="1")
        settings.update(env)
        return subprocess.check_output([bench.ROOT / "tools/native-xllc", command, root or self.source, *args],
                                       cwd=bench.ROOT, env=settings, text=True).splitlines()

    def test_capabilities(self):
        """Fail closed on unavailable features and other architectures."""
        self.assertIn("-Dsha512_arm", self.arguments("-I", "rx-hash=lib/hash", "--clang-arg=-fPIC"))
        self.assertIn("-Dsha512_arm", self.arguments(OS="Darwin", ARCH="arm64"))
        # No missing capability can be inferred from the remaining one.
        for env in (dict(CAPS=""), dict(CAPS="0"), dict(CAPS=str(1 << 17)), dict(CAPS=str(1 << 21)),
                    dict(OS="Darwin", SHA3="0"), dict(OS="Darwin", SHA512=""), dict(OS="Other"),
                    dict(ARCH="x86_64"), dict(SHA512_PORTABLE="1")):
            self.assertNotIn("-Dsha512_arm", self.arguments(**env))

    def test_cross(self):
        """An explicit target or ISA override takes priority over the build machine."""
        # Keep checking after an explicit import root.
        for args in (("--target", "aarch64-unknown-linux-gnu"), ("--target=x86_64-unknown-linux-gnu",),
                     ("--clang-arg=-mcpu=generic",), ("--emit=wasm",)):
            self.assertNotIn("-Dsha512_arm", self.arguments("-I", "rx-hash=lib/hash", *args))
        self.assertIn("--clang-arg=-march=x86-64-v3", self.arguments(ARCH="x86_64"))
        self.assertNotIn("--clang-arg=-march=x86-64-v3",
                         self.arguments("--target=aarch64-unknown-linux-gnu", ARCH="x86_64"))

    def test_source_target(self):
        """A root triple suppresses host ISA flags even for same-CPU cross builds."""
        host = dict(OS="Darwin", ARCH="arm64")
        self.assertIn("-Dsha512_arm", self.arguments(command="test", root=self.folder, **host))
        # Check both a different ISA and the same ISA on a different OS.
        for cpu in ("x86_64", "aarch64"):
            self.source.write_text(f'  target triple = "{cpu}-unknown-linux-gnu"\n')
            self.assertNotIn("-Dsha512_arm", self.arguments(**host))
            self.assertNotIn("-Dsha512_arm", self.arguments(command="test", root=self.folder, **host))
            self.assertNotIn("--clang-arg=-march=x86-64-v3", self.arguments(ARCH="x86_64"))
        self.assertNotIn("-Dsha512_arm", self.arguments(root=self.folder / "missing.xlls", **host))
