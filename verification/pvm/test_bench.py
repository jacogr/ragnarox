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


class SamplingTests(unittest.TestCase):
    @staticmethod
    def output(args, **kwargs):
        """Keep warmups conspicuously different from all three reported values."""
        _, mode, engine, case = args
        assert mode == "sample"
        times = [7000, 3000, 99000, 99000] + [1000] * 5 + [2000] * 5
        return "".join(f"{engine},{case},{i},0,{ns}\n" for i, ns in enumerate(times))

    def test_isolated_series(self):
        """Each case and engine gets its own child, balanced in both pass orders."""
        cases = [f"case-{i}" for i in range(11)]
        for reverse in (False, True):
            with patch.object(subprocess, "check_output", side_effect=self.output) as run:
                group = bench.series("driver", cases, reverse=reverse)
            self.assertEqual(run.call_count, 132)
            expected = [["rx", "polkavm"], ["polkavm", "rx"]]
            if reverse:
                expected.reverse()
            self.assertEqual(group["order"], expected * 3)
            self.assertEqual([call.args[0][2:] for call in run.call_args_list],
                             [[engine, case] for order in group["order"]
                              for case in cases for engine in order])
        self.assertEqual(bench.INDICES, {"Process-first": [0], "Fresh admission": [1],
                                         "Reused": list(range(4, 14))})
        self.assertEqual([bench.elapsed(group, "rx", cases[0], window)
                          for _, window in bench.WINDOWS], [7000, 3000, 1500])

    def test_reject_bad_stream(self):
        """A missing warmup, stale protocol or foreign sample invalidates the run."""
        rows = self.output(["driver", "sample", "rx", "test"]).splitlines()
        for bad in (rows[:-1], rows + rows[:1], rows[::-1], rows[:1] + rows[:-1]):
            with self.assertRaises(ValueError):
                bench.samples(bad, "rx", "test")
        for first in ("polkavm,test,0,1,1", "rx,other,0,1,1", "rx,test,0,-1,1", "rx,test,0,0,0"):
            with self.assertRaises(ValueError):
                bench.samples([first] + rows[1:], "rx", "test")

    def test_windows(self):
        """Matching passes with the same invalid protocol cannot form a comparison."""
        import isa
        import levels

        for data in (dict(schema=bench.SCHEMA), dict(schema=bench.SCHEMA, windows={})):
            with self.assertRaisesRegex(ValueError, "windows"):
                bench.summary(data)
            with self.assertRaisesRegex(ValueError, "windows"):
                levels.comparison(data, data)
            with self.assertRaisesRegex(ValueError, "windows"):
                isa.comparison([data] * len(isa.LEVELS))

    def test_replay_guards(self):
        """Reject truncated or unbalanced sets even when individual rows are valid."""
        cases = [f"case-{i}" for i in range(11)]
        with patch.object(subprocess, "check_output", side_effect=self.output):
            group = dict(cases=cases, **bench.series("driver", cases))
        bench.validate(group)
        with self.assertRaises(ValueError):
            bench.validate({**group, "rounds": [group["rounds"][0]] * bench.ROUNDS})
        for key in ("cases", "rounds", "order"):
            with self.assertRaises(ValueError):
                bench.validate({**group, key: group[key][1:]})
        with self.assertRaises(ValueError):
            bench.validate({**group, "order": [group["order"][0]] * 6})
        group["rounds"][-1]["polkavm"][cases[-1]].pop()
        with self.assertRaises(ValueError):
            bench.validate(group)

    def test_oracle_precedes_sampling(self):
        """Discard stale fixtures and reject any mutation between the paired reads."""
        import tempfile
        from pathlib import Path
        import guests

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            binary = folder / "driver"
            fixture = folder / "tiny.fixture"
            fixture.write_bytes(b"stale")

            def generate(args, cwd, check, timeout):
                self.assertEqual(args, [binary, "prepare"])
                self.assertEqual(cwd, folder)
                self.assertFalse(fixture.exists())
                fixture.write_bytes(b"fresh")

            def change(*args, **kwargs):
                self.assertEqual(fixture.read_bytes(), b"fresh")
                fixture.write_bytes(b"changed")
                return {}

            with patch.object(guests, "build", return_value=(binary, folder)), \
                    patch.object(guests, "CASES", ["tiny"]), \
                    patch.object(subprocess, "run", side_effect=generate), \
                    patch.object(bench, "series", side_effect=change):
                with self.assertRaisesRegex(ValueError, "changed guest fixture"):
                    bench.compiled(None, None, None)
