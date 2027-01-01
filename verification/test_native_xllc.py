# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check launcher transparency before the nightly compiler is installed."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SelectionTests(unittest.TestCase):
    def setUp(self):
        """Use a compiler that records every argument, including separate values."""
        (ROOT / "build").mkdir(exist_ok=True)
        work = tempfile.TemporaryDirectory(dir=ROOT / "build")
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.source = self.folder / "example.xlls"
        self.source.touch()
        self.compiler = self.folder / "compiler"
        self.compiler.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
        self.compiler.chmod(0o755)

    def arguments(self, *args, fusion="0"):
        """Exercise the real wrapper without depending on the host ISA."""
        settings = dict(PATH=os.environ["PATH"], XLLC=str(self.compiler), PVM_FUSION=fusion)
        return subprocess.check_output([ROOT / "tools/native-xllc", *args],
                                       cwd=ROOT, env=settings, text=True).splitlines()

    def test_source_commands(self):
        """Only explicit fusion may change a source command."""
        # Exercise every command that accepts the fusion define.
        for command in ("build", "test", "check", "expand", "inspect"):
            args = [command, str(self.source), "--clang-arg=-fPIC", "-O3"]
            self.assertEqual(self.arguments(*args), args)
            self.assertEqual(self.arguments(*args, fusion="1"), [*args, "-Dpvm_fusion"])
        self.assertEqual(self.arguments("--version", fusion="1"), ["--version"])

    def test_project_settings(self):
        """Leave root discovery, target selection and explicit overrides to xllc."""
        self.source.write_text('target triple = "aarch64-unknown-linux-gnu"\n')
        # Each explicit override must reach xllc in its original order.
        for flags in ([], ["-Irx-pvm=pvm"], ["--no-config", "-I", "rx-trie=trie"],
                      ["--target", "aarch64-unknown-linux-gnu"], ["--target=x86_64-unknown-linux-gnu"],
                      ["--clang-arg=-march=armv8-a"], ["--clang-arg", "-mcpu=generic"], ["--emit=wasm"]):
            with self.subTest(flags=flags):
                args = ["build", str(self.source), *flags]
                self.assertEqual(self.arguments(*args), args)
        self.assertEqual(self.arguments("test", str(self.folder)), ["test", str(self.folder)])
