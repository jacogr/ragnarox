# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify the paired preparation and dispatch experiments without building a guest."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import bench
import guests
import lazy_map as maps


class DispatchCompatibilityTests(unittest.TestCase):
    def test_staged_bridges(self):
        """Check the pinned interpreter against current modules after setup."""
        compiler = shutil.which(os.environ.get("XLLC", "build/xllc"))
        # Protocol-only runs can precede setup or use a shallow checkout.
        if not compiler:
            self.skipTest("requires xllc")
        if subprocess.run(["git", "cat-file", "-e", maps.BEFORE_BASES], capture_output=True).returncode:
            self.skipTest("requires dispatch-bases history")
        Path("build").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir="build") as directory:
            _, imports = maps.dispatch_imports(Path(directory))
            for src, _ in maps.DRIVERS:
                extra = maps.LIBC if src == "guest" else []
                with self.subTest(driver=src):
                    subprocess.run([compiler, "check", bench.HERE / f"{src}.xlls", *imports, *extra], check=True)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        """Exercise the ordinary unfused offset map comparison."""
        self.prepare(("default", "lazy"), ((), ("-Dpvm_lazy_map",)))

    def prepare(self, pair, defines, *, fused=False, experiment=None):
        """Build two mock series with known ratios and conspicuously slow warmups."""
        def sample(args, **kwargs):
            """Emit the checked bridge row format for one simulated process."""
            driver, mode, engine, case = args
            self.assertEqual((mode, engine), ("sample", "rx"))
            factor = 2 if driver.name.startswith(pair[1] + "-") else 1
            ns = [1000, 2000, 99000, 99000] + [3000] * 10
            return "\n".join(f"rx,{case},{i},0,{t * factor}" for i, t in enumerate(ns))

        builds = {}
        for arm, flags in zip(pair, defines, strict=True):
            builds[arm] = {}
            for source, _ in maps.DRIVERS:
                compiler = dict(xllc=[*flags, maps.FUSION] if fused else list(flags), clang=["clang"], version="test")
                builds[arm][source] = dict(compiler=compiler, object=arm, binary=arm)
        cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
        with patch("subprocess.check_output", side_effect=sample) as calls:
            self.data = dict(schema=bench.SCHEMA, windows=bench.INDICES, cpu="test", arch="x86_64",
                             revision="test", pvm_fusion=fused, builds=builds, fixture=maps.digest(bench.FIXTURE),
                             fixtures=dict.fromkeys(guests.CASES, "test"),
                             micro=maps.series("perf", cases, None, Path("test"), pair, experiment),
                             guests=maps.series("guest", guests.CASES, None, Path("test"), pair, experiment))
        self.calls = [call.args[0] for call in calls.call_args_list]

    def test_schedule_and_windows(self):
        """Check paired launch order, medians and exclusion of warmups."""
        self.assertEqual(len(self.calls), 264)
        for i in range(0, len(self.calls), 2):
            a, b = self.calls[i:i + 2]
            self.assertEqual(a[1:], b[1:])
            first = ("default", "lazy")[(i // 22) % 2]
            self.assertEqual(a[0].name.split("-")[0], first)
            self.assertNotEqual(a[0], b[0])
        text = maps.summary(self.data)
        self.assertEqual(text.count("1.000 → 2.000 (2.000×)"), 22)
        self.assertEqual(text.count("2.000 → 4.000 (2.000×)"), 22)
        self.assertEqual(text.count("3.000 → 6.000 (2.000×)"), 22)

    def test_branch_windows(self):
        """Require the selected experiment on both drivers and replay all three windows."""
        self.data["experiment"] = "branch"
        for source, _ in maps.DRIVERS:
            self.data["builds"]["lazy"][source]["compiler"]["xllc"] = ["-Dpvm_lazy_branch"]
        text = maps.summary(self.data)
        self.assertIn("Ragnaröx branch linking", text)
        self.assertEqual(text.count("(2.000×)"), 66)
        self.data["experiment"] = "map"
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_mixed_experiments(self):
        """A branch report must reject a guest compiled for offset maps."""
        self.data["experiment"] = "branch"
        self.data["builds"]["lazy"]["perf"]["compiler"] = dict(
            xllc=["-Dpvm_lazy_branch"], clang=["clang"], version="test")
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_directional_comparisons(self):
        """Each comparison uses its actual control for all 22 workload ratios."""
        direct = ("-Dpvm_directional",)
        for experiment, pair, defines in (
            ("directional", ("default", "directional"), ((), direct)),
            ("directional-branch", ("directional", "both"), (direct, (*direct, "-Dpvm_lazy_branch"))),
        ):
            with self.subTest(experiment=experiment):
                self.prepare(pair, defines, fused=True)
                del self.data["pvm_fusion"]
                self.data["experiment"] = experiment
                text = maps.summary(self.data)
                self.assertIn(f"{pair[0]} → {pair[1]}", text)
                self.assertEqual(text.count("(2.000×)"), 66)
                self.assertEqual(len(self.calls), 264)
                self.assertEqual(self.calls[0][0].name, pair[0] + "-perf")
                self.assertEqual(self.calls[22][0].name, pair[1] + "-perf")
                # Neither arm may silently drop or inherit an unrelated option.
                self.data["builds"][pair[0]]["perf"]["compiler"]["xllc"] = ["-Dpvm_lazy_branch", maps.FUSION]
                with self.assertRaises(ValueError):
                    maps.summary(self.data)

    def test_combined_requires_directional(self):
        """A lazy-only guest cannot represent the combined candidate."""
        self.prepare(("directional", "both"),
                     (("-Dpvm_directional",), ("-Dpvm_directional", "-Dpvm_lazy_branch")), fused=True)
        del self.data["pvm_fusion"]
        self.data["experiment"] = "directional-branch"
        self.data["builds"]["both"]["guest"]["compiler"]["xllc"].remove("-Dpvm_directional")
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_available_experiments(self):
        """Keep historical comparisons replayable without offering identical builds."""
        self.assertEqual(maps.ACTIVE, ("map", "branch", "gas", "direct-next", "post-rw", "dispatch-bases", "dynamic-tail"))
        self.assertNotIn("Control uses", maps.summary(self.data))
        self.data["baseline"] = "directional dispatch with eager branch linking"
        self.assertIn("Control uses directional dispatch with eager branch linking.", maps.summary(self.data))

    def dispatch_commands(self, root=None):
        """Construct native commands for both drivers and both arms."""
        for arm, flags in maps.EXPERIMENTS[self.data["experiment"]][1].items():
            path = root if arm == "previous" else "pvm"
            for src, info in self.data["builds"][arm].items():
                imports = [f"rx-pvm={path}" if a == "rx-pvm=pvm" else a for a in maps.IMPORTS]
                extra = maps.LIBC if src == "guest" else []
                info["compiler"]["xllc"] = [
                    "xllc", "build", f"verification/pvm/{src}.xlls", *imports, *extra, "-O3", *flags,
                    "--emit=obj", "-o", f"/tmp/{arm}-{src}.o", "--clang-arg=-march=x86-64-v3",
                    "--clang-arg=-mtune=generic", "--verbose",
                ]
                info["compiler"]["clang"] = ["clang", "-O3", "-march=x86-64-v3", "-mtune=generic"]

    def test_dynamic_tail(self):
        """Keep all 22 cases, three windows and eight pairs on the checked default."""
        self.prepare(("default", "dynamic-tail"), ((), ("-Dpvm_dynamic_tail",)), experiment="dynamic-tail")
        self.data.update(experiment="dynamic-tail", rustflags="-C target-cpu=x86-64-v3")
        self.dispatch_commands()
        text = maps.summary(self.data)
        self.assertIn("8 process pairs", text)
        self.assertEqual(text.count("(2.000×)"), 66)
        self.assertEqual(len(self.calls), 352)
        for group in ("micro", "guests"):
            for case in self.data[group]["cases"]:
                launches = [args[0].name.rsplit("-", 1)[0] for args in self.calls if args[-1] == case]
                self.assertEqual(launches, ["default", "dynamic-tail", "dynamic-tail", "default"] * 4)
        for arm, builds in self.data["builds"].items():
            for src, info in builds.items():
                command = info["compiler"]["xllc"]
                with self.subTest(arm=arm, src=src), self.assertRaises(ValueError):
                    command.insert(3, "--define=pvm_direct_next")
                    maps.summary(self.data)
                command.pop(3)
        for key, value in (("arch", "arm64"), ("rustflags", ""), ("pvm_fusion", True)):
            with self.subTest(key=key), patch.dict(self.data, {key: value}), self.assertRaises(ValueError):
                maps.summary(self.data)

    def test_dispatch_sources(self):
        """Require distinct sources and eight alternating pairs on both bridges."""
        self.prepare(("previous", "default"), ((), ()), experiment="dispatch-bases")
        root = str(bench.OUT.with_name("lazy-dispatch-bases") / "temp" / "previous-pvm")
        self.data.update(experiment="dispatch-bases", baseline=maps.BEFORE_BASES, previous_root=root,
                         interpreters=dict(previous="previous", default=maps.digest(Path("pvm/interpreter.xlls"))))
        self.dispatch_commands(root)
        self.assertEqual(len(self.calls), 352)
        with patch.object(maps, "BEFORE_HASH", "previous"):
            self.assertIn("8 process pairs", maps.summary(self.data))
            # Replay the measured revision independently of the working tree.
            with patch.dict(self.data, revision=maps.BASES_REVISION,
                            interpreters=dict(previous="previous", default=maps.BASES_HASH)):
                self.assertIn("8 process pairs", maps.summary(self.data))
            self.data["interpreters"]["previous"] = self.data["interpreters"]["default"]
            with self.assertRaisesRegex(ValueError, "sources"):
                maps.summary(self.data)
            self.data["interpreters"]["previous"] = maps.BEFORE_HASH
            for arm, builds in self.data["builds"].items():
                for src, info in builds.items():
                    command = info["compiler"]["xllc"]
                    for change in ("--define=pvm_fusion", "--define=pvm_direct_next"):
                        with self.subTest(arm=arm, src=src, change=change), self.assertRaises(ValueError):
                            command.insert(3, change)
                            maps.summary(self.data)
                        command.pop(3)
                    for index in (2, 4, 6, command.index("--emit=obj")):
                        with self.subTest(arm=arm, src=src, index=index), self.assertRaises(ValueError):
                            saved, command[index] = command[index], "unexpected"
                            maps.summary(self.data)
                        command[index] = saved

    def test_gas_windows(self):
        """Keep all 22 cases, both Doom guests and six balanced process pairs."""
        self.prepare(("default", "gas"), ((), ("-Dpvm_gas_push",)))
        self.data["experiment"] = "gas"
        text = maps.summary(self.data)
        self.assertIn("default → gas", text)
        self.assertEqual(len(self.calls), 264)
        for case in ("doom-init", "doom-tick"):
            launches = [args[0].name for args in self.calls if args[-1] == case]
            self.assertEqual(launches, ["default-guest", "gas-guest", "gas-guest", "default-guest"] * 3)
        for value in (1, 2, 3):
            self.assertEqual(text.count(f"{value}.000 → {2 * value}.000 (2.000×)"), 22)

    def test_gas_isolation(self):
        """Reject a missing gas flag or any unrelated flag on either arm."""
        for arm, source, flags in (
            ("gas", "guest", []),
            ("gas", "perf", ["-Dpvm_gas_push", "-Dpvm_lazy_branch"]),
            ("default", "perf", ["-Dpvm_gas_push"]),
        ):
            with self.subTest(arm=arm, source=source):
                self.prepare(("default", "gas"), ((), ("-Dpvm_gas_push",)))
                self.data["experiment"] = "gas"
                self.data["builds"][arm][source]["compiler"]["xllc"] = list(flags)
                with self.assertRaises(ValueError):
                    maps.summary(self.data)

    def test_direct_next_windows(self):
        """Keep all 22 cases, both guest drivers and six balanced process pairs."""
        self.prepare(("default", "direct-next"), ((), ("-Dpvm_direct_next",)))
        self.data["experiment"] = "direct-next"
        text = maps.summary(self.data)
        self.assertIn("default → direct-next", text)
        self.assertEqual(len(self.calls), 264)
        # Both Doom cases follow the same alternating order as the other workloads.
        for case in ("doom-init", "doom-tick"):
            launches = [args[0].name for args in self.calls if args[-1] == case]
            pair = ["default-guest", "direct-next-guest"]
            self.assertEqual(launches, (pair + pair[::-1]) * 3)
        # Check each of the three reported windows independently.
        for value in (1, 2, 3):
            self.assertEqual(text.count(f"{value}.000 → {2 * value}.000 (2.000×)"), 22)

    def test_direct_next_isolation(self):
        """Require one extra flag on the candidate and no fusion on either arm."""
        flag = "-Dpvm_direct_next"
        # Cover missing and misplaced flags on both driver types.
        for arm, source, flags in (
            ("direct-next", "guest", []),
            ("direct-next", "perf", [flag, maps.FUSION]),
            ("default", "guest", [maps.FUSION]),
            ("default", "perf", [flag]),
        ):
            with self.subTest(arm=arm, source=source):
                self.prepare(("default", "direct-next"), ((), (flag,)))
                self.data["experiment"] = "direct-next"
                self.data["builds"][arm][source]["compiler"]["xllc"] = flags
                with self.assertRaises(ValueError):
                    maps.summary(self.data)
        self.prepare(("default", "direct-next"), ((), (flag,)), fused=True)
        self.data["experiment"] = "direct-next"
        with self.assertRaises(ValueError):
            maps.summary(self.data)
        del self.data["pvm_fusion"]
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_post_rw_windows(self):
        """Compare resident stores with both arms fused across all three windows."""
        self.prepare(("default", "post-rw"), ((), ("-Dpvm_fusion_post_rw",)), fused=True)
        self.data["experiment"] = "post-rw"
        text = maps.summary(self.data)
        self.assertIn("default → post-rw", text)
        self.assertEqual(len(self.calls), 264)
        # Both Doom guests must follow the same balanced schedule.
        for case in ("doom-init", "doom-tick"):
            launches = [args[0].name for args in self.calls if args[-1] == case]
            self.assertEqual(launches, ["default-guest", "post-rw-guest", "post-rw-guest", "default-guest"] * 3)
        # Each window covers all 22 workloads.
        for value in (1, 2, 3):
            self.assertEqual(text.count(f"{value}.000 → {2 * value}.000 (2.000×)"), 22)

    def test_post_rw_isolation(self):
        """Require the resident store flag alone on the candidate."""
        # Reject missing, combined and misplaced defines on both driver types.
        for arm, source, flags in (
            ("post-rw", "guest", []),
            ("post-rw", "perf", ["-Dpvm_fusion_post_rw", "-Dpvm_fusion_store_stride"]),
            ("default", "perf", ["-Dpvm_fusion_post_rw"]),
        ):
            with self.subTest(arm=arm, source=source):
                self.prepare(("default", "post-rw"), ((), ("-Dpvm_fusion_post_rw",)), fused=True)
                self.data["experiment"] = "post-rw"
                self.data["builds"][arm][source]["compiler"]["xllc"] = [*flags, maps.FUSION]
                with self.assertRaises(ValueError):
                    maps.summary(self.data)

    def test_fusion_selection(self):
        """Keep current map measurements unfused and historical reports replayable."""
        self.prepare(("default", "lazy"), ((), ("-Dpvm_lazy_map",)), fused=True)
        with self.assertRaises(ValueError):
            maps.summary(self.data)
        self.data["pvm_fusion"] = False
        with self.assertRaises(ValueError):
            maps.summary(self.data)
        del self.data["pvm_fusion"]
        self.assertIn("default → lazy", maps.summary(self.data))

    def test_post_rw_requires_fusion(self):
        """Reject a missing parent define on either resident store build."""
        # Check the control and candidate independently.
        for arm in ("default", "post-rw"):
            self.prepare(("default", "post-rw"), ((), ("-Dpvm_fusion_post_rw",)), fused=True)
            self.data["experiment"] = "post-rw"
            self.data["builds"][arm]["guest"]["compiler"]["xllc"].remove(maps.FUSION)
            with self.assertRaises(ValueError):
                maps.summary(self.data)

    def test_bad_order(self):
        """Reject a repeated launch order even if the schedule metadata is correct."""
        group = self.data["guests"]
        group["rounds"][1] = group["rounds"][0]
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_stale_binary(self):
        """Catch a driver copied before the candidate link completed."""
        self.data["builds"]["lazy"]["guest"]["binary"] = "default"
        with self.assertRaises(ValueError):
            maps.summary(self.data)

    def test_missing_define(self):
        """Require the opt-in flag on both candidate bridges."""
        self.data["builds"]["lazy"]["perf"]["compiler"]["xllc"].remove("-Dpvm_lazy_map")
        with self.assertRaises(ValueError):
            maps.summary(self.data)
