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
            "uname": 'echo "$ARCH"',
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
                        ARCH="x86_64")
        settings.update(env)
        return subprocess.check_output([bench.ROOT / "tools/native-xllc", command, root or self.source, *args],
                                       cwd=bench.ROOT, env=settings, text=True).splitlines()

    def test_cross(self):
        """Pass explicit targets through without native x86 flags."""
        flag = "--clang-arg=-march=x86-64-v3"
        self.assertIn(flag, self.arguments())
        self.assertNotIn(flag, self.arguments(ARCH="arm64"))
        # Both forms may follow a caller-supplied import root.
        for args in (("--target", "aarch64-unknown-linux-gnu"), ("--target=x86_64-unknown-linux-gnu",)):
            self.assertNotIn(flag, self.arguments("-I", "lib=vendor/xllc-lib/lib", *args))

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
