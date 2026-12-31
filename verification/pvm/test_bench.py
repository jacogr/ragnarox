# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check compiler arguments and sampling without running any measurements."""

import os
import subprocess
import unittest
from unittest.mock import patch

import bench
import bench_compiler


class CompilerTests(unittest.TestCase):
    def test_linux_arm(self):
        """Propagate the ISA to both native drivers and the locked Rust build."""
        self.assertEqual(bench_compiler.flags(bench.ARM_TARGET), ["-march=armv8.2-a+sha3", "-mtune=generic"])
        self.assertNotIn(bench.ARM_TARGET, bench_compiler.LEVELS)
        expected = ["-C", "target-cpu=generic", "-C",
                    "target-feature=+crc,+dpb,+lor,+lse,+pan,+ras,+rdm,+sha2,+sha3,+vh"]
        # Cargo gives its encoded channel precedence over the space-separated channel.
        for key, sep in (("RUSTFLAGS", " "), ("CARGO_ENCODED_RUSTFLAGS", "\x1f")):
            # Inspect both language settings while the scoped environment is active.
            def check(out, compiler, isa, optimization):
                self.assertEqual(isa, "armv8.2-a+sha3")
                self.assertEqual(os.environ["RX_BENCH_ISA"], isa)
                self.assertEqual(os.environ[key].split(sep), ["-g", *expected])
                self.assertEqual(bench.rust_flags(bench.target_info(isa)), expected)

            with patch.dict(os.environ, {key: "-g"}, clear=True), patch.object(bench, "measure_suite", check), \
                    patch("platform.machine", return_value="aarch64"), patch("platform.system", return_value="Linux"):
                bench.run(bench.OUT, "build/xllc")
                self.assertEqual(os.environ[key], "-g")

    def test_machine_args(self):
        """Keep explicit sweeps and the historical default independent of project settings."""
        self.assertEqual(bench_compiler.machine_args([]), ["--no-config"])
        # Expansion and code generation must agree for every sweep level.
        for isa in (*bench_compiler.LEVELS, bench.ARM_TARGET):
            self.assertEqual(bench_compiler.machine_args(bench_compiler.flags(isa)),
                             [f"--clang-arg=-march={isa}", "--clang-arg=-mtune=generic"])

    def test_defines(self):
        """Both launchers pass only the requested fusion define."""
        for value in (None, "0", "1"):
            with self.subTest(value=value), patch.dict(os.environ, XLLC="/bin/echo",
                                                        RX_BENCH_OPT="O3", RX_BENCH_ISA=""):
                os.environ.pop("PVM_FUSION", None)
                # Absence exercises the native and benchmark defaults.
                if value is not None:
                    os.environ["PVM_FUSION"] = value
                expected = [bench_compiler.FUSION] if value == "1" else []
                for wrapper in ("tools/native-xllc", "verification/pvm/bench_compiler.py"):
                    args = subprocess.check_output([wrapper, "test", "-O3"], text=True).split()
                    self.assertEqual([a for a in args if a.startswith("-D")], expected)
                with patch("sys.argv", ["bench.py"]), patch.object(bench, "run") as run:
                    bench.main()
                    run.assert_called_once_with(bench.OUT, "/bin/echo")

    def test_indirect_transfers(self):
        """Keep linked entry calls distinct from tail jumps and library calls."""
        import linked

        asm = """    75bc: ff 14 ca     callq *(%rdx,%rcx,8)
    7100: ff e0        jmpq *%rax
    7102: e9 00 00 00 00  jmp 0x7107
    7107: ff 15 00 00 00 00  callq *(%rip)
    710d: ff 15 04 00 00 00  callq *0x4(%rip)"""
        self.assertEqual([(m[1], m[3]) for m in linked.INDIRECT.finditer(asm)],
                         [("75bc", "call"), ("7100", "jmp")])

    def test_invalid_fusion(self):
        """A typo must fail before compiling or launching a benchmark."""
        with patch.dict(os.environ, XLLC="/bin/echo", PVM_FUSION="yes"):
            with self.assertRaises(ValueError):
                bench_compiler.fusion_enabled()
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
