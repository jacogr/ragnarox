# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check dispatch selection without running any measurements."""

import os
import subprocess
import unittest
from unittest.mock import patch

import bench
import bench_compiler


class DispatchTests(unittest.TestCase):
    def test_selection(self):
        """Keep the native and benchmark commands in sync with the output paths."""
        # Exercise the default and both explicit overrides independently of fusion.
        for value, enabled, folder in ((None, True, "performance"), ("1", True, "performance"),
                                       ("0", False, "shared")):
            with self.subTest(value=value), patch.dict(os.environ, XLLC="/bin/echo", PVM_FUSION="0"):
                os.environ.pop("PVM_TAIL", None)
                # Absence must exercise the actual defaults of both entry points.
                if value is not None:
                    os.environ["PVM_TAIL"] = value
                args = subprocess.check_output(["tools/native-xllc", "check"], text=True).split()
                self.assertEqual(args.count(bench_compiler.TAIL), int(enabled))
                self.assertEqual(bench_compiler.tail_enabled(), enabled)
                with patch("sys.argv", ["bench.py"]), patch.object(bench, "run") as run:
                    bench.main()
                    run.assert_called_once_with(bench.OUT.with_name(folder), "/bin/echo")

    def test_invalid_dispatch(self):
        """A typo must fail before compiling or launching a benchmark."""
        with patch.dict(os.environ, XLLC="/bin/echo", PVM_TAIL="yes"):
            with self.assertRaises(ValueError):
                bench_compiler.tail_enabled()
            result = subprocess.run(["tools/native-xllc", "check"], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
