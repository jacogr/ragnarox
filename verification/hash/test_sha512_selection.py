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
        """Substitute only the architecture and compiler, keeping real wrapper logic."""
        (bench.ROOT / "build").mkdir(exist_ok=True)
        work = tempfile.TemporaryDirectory(dir=bench.ROOT / "build")
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.source = self.folder / "example.xlls"
        self.source.touch()
        scripts = {
            "uname": 'case "$1" in -m) echo "$ARCH";; -s) echo "$OS";; esac',
            "compiler": 'printf "%s\\n" "$@"',
        }
        # The fake compiler prints its exact argument vector without reading sources.
        for name, body in scripts.items():
            path = self.folder / name
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o755)

    def arguments(self, *args, command="build", root=None, **env):
        """Run the real wrapper with the simulated host architecture."""
        settings = dict(PATH=f"{self.folder}:{os.environ['PATH']}", XLLC=str(self.folder / "compiler"),
                        ARCH="x86_64", OS="Linux")
        settings.update(env)
        return subprocess.check_output([bench.ROOT / "tools/native-xllc", command, root or self.source, *args],
                                       cwd=bench.ROOT, env=settings, text=True).splitlines()

    def test_linux_arm(self):
        """Apply a fixed ISA even with PIC, imports or an explicit optimization level."""
        flags = ["--clang-arg=-march=armv8.2-a+sha3", "--clang-arg=-mtune=generic"]
        # Match feature-sensitive source commands and native test compilation.
        for command in ("build", "test", "check", "expand", "inspect"):
            args = self.arguments("-I", "lib=vendor/xllc-lib/lib", "--clang-arg=-fPIC", "-O3",
                                  command=command, ARCH="aarch64")
            self.assertEqual(args[-2:], flags)
        self.assertEqual(self.arguments(ARCH="arm64")[-2:], flags)
        self.assertNotIn(flags[0], self.arguments(ARCH="arm64", OS="Darwin"))

    def test_arm_overrides(self):
        """Do not append either baseline flag to caller-selected targets."""
        # Exercise both spellings of the forwarded machine arguments.
        for override in (("--target", "aarch64-unknown-linux-gnu"), ("--target=x86_64-unknown-linux-gnu",),
                         ("--clang-arg=-march=armv8-a",), ("--clang-arg", "-mcpu=generic"),
                         ("--clang-arg=-mtune=neoverse-n2",), ("--emit=wasm",)):
            args = self.arguments("-I", "lib=vendor/xllc-lib/lib", *override, ARCH="aarch64")
            self.assertEqual(args[-len(override):], list(override))
        self.source.write_text('target triple = "aarch64-unknown-linux-gnu"\n')
        self.assertNotIn("--clang-arg=-mtune=generic", self.arguments(ARCH="aarch64"))

    def test_triple_prose(self):
        """Keep ordinary builds enabled when prose includes the word triple."""
        flag = "--clang-arg=-march=armv8.2-a+sha3"
        self.source.write_text('; three inputs form a triple\n&test "a target triple is prose" {}\n')
        self.assertIn(flag, self.arguments(ARCH="aarch64"))
        self.assertIn(flag, self.arguments(ARCH="aarch64", command="test", root=self.folder))
        self.source.write_text('target ; split across lines\n triple = "x86_64-unknown-linux-gnu"\n')
        self.assertNotIn(flag, self.arguments(ARCH="aarch64"))
        self.assertNotIn(flag, self.arguments(ARCH="aarch64", command="test", root=self.folder))

    def test_cross(self):
        """Pass explicit targets through without native x86 flags."""
        flag = "--clang-arg=-march=x86-64-v3"
        self.assertIn(flag, self.arguments())
        self.assertNotIn(flag, self.arguments(ARCH="arm64", OS="Darwin"))
        # Both forms may follow a caller-supplied import root.
        for args in (("--target", "aarch64-unknown-linux-gnu"), ("--target=x86_64-unknown-linux-gnu",)):
            self.assertNotIn(flag, self.arguments("-I", "lib=vendor/xllc-lib/lib", *args))

    def test_x86_overrides(self):
        """Leave explicit machine choices and WebAssembly to the caller."""
        # Check both Clang spellings as well as a non-native output format.
        for flags in (("--clang-arg=-march=x86-64",), ("--clang-arg", "-mtune=generic"),
                      ("--clang-arg", "--target=wasm32-unknown-unknown"), ("--emit=wasm",)):
            with self.subTest(flags=flags):
                self.assertEqual(self.arguments(*flags, PVM_FUSION="0"), ["build", str(self.source), *flags])

    def test_project_roots(self):
        """Let the compiler handle discovery, explicit overrides and isolation."""
        # Discovery, override and isolation should pass through unchanged.
        for flags in ((), ("-Irx-pvm=pvm",), ("--no-config", "-I", "rx-trie=trie")):
            with self.subTest(flags=flags):
                args = self.arguments(*flags, ARCH="arm64", OS="Darwin", PVM_FUSION="0")
                self.assertEqual(args, ["build", str(self.source), *flags])

    def test_source_target(self):
        """A source triple suppresses host flags for the entire invocation."""
        flag = "--clang-arg=-march=x86-64-v3"
        self.assertIn(flag, self.arguments(command="test", root=self.folder))
        # Check both a different ISA and the same ISA on a different OS.
        for cpu in ("x86_64", "aarch64"):
            self.source.write_text(f'  target triple = "{cpu}-unknown-linux-gnu"\n')
            self.assertNotIn(flag, self.arguments())
            self.assertNotIn(flag, self.arguments(command="test", root=self.folder))
        self.assertNotIn(flag, self.arguments(root=self.folder / "missing.xlls"))
