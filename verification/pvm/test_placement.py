# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check placement gates and the paired reports without timing any code."""

from collections import Counter
from itertools import permutations
from pathlib import Path
import hashlib
import unittest
from unittest.mock import patch

import bench
import guests
import placement as p


class PlacementTests(unittest.TestCase):
    def test_sites(self):
        """Keep the two word remainder sites and exclude all six multi-exit sites."""
        names = p.sites()
        self.assertEqual(len(names), 76)
        self.assertTrue(set(names).isdisjoint(p.EXCLUDED))
        self.assertIn("thread.rem.s.word", names)
        self.assertIn("thread.rem.u.word", names)

    def test_window(self):
        """Reject control flow or instruction changes inside the expected sequence."""
        asm = """.Lthread.sum:
 cmpq %rsi, 200(%rdi)
 jbe .LBB2_1
 movq 208(%rdi), %rax
 movq (%rax,%rsi,8), %rax
 jmpq *%rax # TAILCALL
.LBB2_1:
 retq
.Lfunc_end2:
"""
        for early in (False, True):
            changed = p.control(asm, ["thread.sum"], early)
            self.assertEqual(changed.index(".nops") > changed.index("jmpq"), early)
            self.assertNotIn("jbe", changed)
            # A different branch target or an extra label invalidates placement.
            for bad in (asm.replace("jbe .LBB2_1", "jbe .LBB2_3"), asm.replace("jmpq", ".Lother:\n jmpq")):
                with self.assertRaises(ValueError):
                    p.control(bad, ["thread.sum"], early)

        split = p.control(asm, ["thread.sum"], padding={"thread.sum": 5})
        self.assertIn("jbe .LBB2_1", split)
        self.assertIn("movq (%rax,%rsi,8), %rax\n\t.nops 5, 9\n jmpq *%rax", split)
        self.assertIn(".nops 27, 9\n.LBB2_1:", split)

    def test_checked_windows(self):
        """Keep the short branch over both loads, the jump and exactly 32 NOP bytes."""
        reference = b"prefix" + p.padded(0) + b"suffix"
        # Check every possible split including already aligned sites.
        for before in range(32):
            actual = b"prefix" + p.padded(before) + b"suffix"
            self.assertEqual(len(actual), len(reference))
            self.assertEqual(actual[6:26], p.GUARD[:-1] + b"\x2d" + p.TAIL[:-2])
            self.assertEqual(actual[26 + before:28 + before], b"\xff\xe0")
            p.verify(reference, actual, [6], "align32", padding={6: before})
        # Reject changes to neighbours, guard, loads, both NOP runs and jump.
        for at in (0, 14, 15, 22, 26, 57, 59, 60):
            changed = bytearray(actual)
            changed[at] ^= 1
            with self.assertRaises(ValueError):
                p.verify(reference, changed, [6], "align32", padding={6: 31})

    def test_bytes(self):
        """Require the exact guard width, tail location and unchanged surrounding text."""
        def code(arm):
            return b"entry" + p.WINDOW[arm] + b"exit"
        for arm in ("nop", "early"):
            p.verify(code("default"), code(arm), [5], arm)
            # Exercise the prefix, guard, indirect jump and suffix checks independently.
            for at in (0, 5, 16, 25, 29):
                changed = bytearray(code(arm))
                changed[at] ^= 1
                with self.assertRaises(ValueError):
                    p.verify(code("default"), changed, [5], arm)

    def test_schedule(self):
        """Each position and ordered neighbour occurs twice across eight rounds."""
        order = p.schedule()
        for column in zip(*order, strict=True):
            self.assertEqual(Counter(column), dict.fromkeys(p.ARMS, 2))
        adjacent = Counter(pair for row in order for pair in zip(row, row[1:]))
        self.assertEqual(adjacent, dict.fromkeys(permutations(p.ARMS, 2), 2))

    def evidence(self, mode, arch="x86_64"):
        """Provide distinct builds and one checked address record per handler."""
        builds, rows = {}, {}
        backend = ["-march=x86-64-v3", "-mtune=generic"] if arch == "x86_64" else []
        # Give each arm a distinct identity.
        for i, arm in enumerate(p.MODES[mode], 1):
            flags = ["-Dpvm_direct_next"] if arm == "direct-next" else []
            compiler = dict(xllc=["-O3", *flags], clang=["-O3", *backend], version="test")
            builds[arm] = {src: dict(object=str(i) * 64, binary=str(i) * 64, assembly=str(i) * 64, compiler=compiler)
                           for src, _ in p.maps.DRIVERS}
            # Model the ordinary object path and isolated candidate roots.
            if mode in p.ENTRY_MODES:
                boundary = p.ENTRY_MODES[mode][arm]
                root = "pvm" if boundary == 16 else f"build/{arm}-test/pvm"
                source = hashlib.sha256(p.entry_source(boundary)).hexdigest()
                # Both drivers use the same tree and distinct object filenames.
                for src, info in builds[arm].items():
                    del info["assembly"]
                    opts = ["-Dpvm_direct_next"] if mode == "entry" and arm != "default" else []
                    imports = [f"rx-pvm={root}" if a == "rx-pvm=pvm" else a for a in p.maps.IMPORTS]
                    libc = p.maps.LIBC if src == "guest" else []
                    args = ["build/xllc", "build", f"verification/pvm/{src}.xlls", *imports, *libc,
                            "-O3", *opts, "--emit=obj", "-o", f"/build/{mode}/{arm}-{src}.o",
                            *("--clang-arg=" + arg for arg in backend), "--verbose"]
                    info["compiler"] = dict(compiler, xllc=args)
                    info["interpreter"] = source
        names = sorted(set(p.sites()) | p.EXCLUDED) if mode in p.FULL else p.sites()
        # Provide a consistent layout for each synthetic handler.
        for i, name in enumerate(names, 1):
            entry = 128 * i
            jump = entry + 59
            # Distribute source-aligned entries across all allowed residues.
            if mode in p.ENTRY_MODES:
                rows[name] = {arm: boundary * i for arm, boundary in p.ENTRY_MODES[mode].items()}
                continue
            # Use entries offset by 16 bytes from a slot boundary.
            if mode in ("packing", "slots"):
                rows[name] = {}
                direct = 80 if mode == "slots" else 64
                spans = (96, direct, 96, 128 if mode == "slots" else 80)
                # Give the direct builds identical bodies at different offsets.
                for arm, span in zip(p.MODES[mode], spans, strict=True):
                    added = 0 if arm == "default" else span - direct
                    offset = 144 + (i - 1) * span
                    rows[name][arm] = dict(entry=65536 + offset, offset=offset, span=span, padding=added,
                                           following=f"next{i}", size=82 if arm == "default" else direct - 4,
                                           sha256=("b" if arm == "default" else "a") * 64)
            # Original placement moves the jump within a fixed span.
            elif mode == "placement":
                rows[name] = dict(entry=entry, default=jump, nop=jump, early=jump - 9)
            else:
                rows[name] = dict(entry=entry, default_entry=entry - 32, default=jump - 32,
                                  guard=entry + 39, loads=[entry + 48, entry + 55], padded=jump,
                                  align16=jump + 5, align32=jump + 5,
                                  padding=dict(padded=[0, 32], align16=[5, 27], align32=[5, 27]))
        return dict(mode=mode, schema=bench.SCHEMA, windows=bench.INDICES, revision="test", cpu="test",
                    arch=arch, os="Linux", isa=bench.X86_TARGET if backend else "",
                    rustflags="-C target-cpu=x86-64-v3" if backend else "",
                    pvm_fusion=False, builds=builds, excluded=[] if mode in p.FULL else sorted(p.EXCLUDED),
                    addresses=dict(perf=rows, guest=rows), fixture=p.maps.digest(bench.FIXTURE),
                    fixtures=dict.fromkeys(guests.CASES, "a" * 64))

    def test_metadata(self):
        """Keep legacy replay and reject stale identities or inconsistent alignment."""
        legacy = self.evidence("placement")
        del legacy["mode"]
        self.assertEqual(p.metadata(legacy), "placement")
        data = self.evidence("alignment")
        # Reports cannot silently change the target or omit a build.
        for key, bad in (("arch", "arm64"), ("pvm_fusion", True), ("builds", {}), ("addresses", {})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.metadata({**data, key: bad})
        row = data["addresses"]["guest"]["thread.sum"]
        duplicate = data["addresses"]["guest"]["thread.add"]["default_entry"]
        with patch.dict(row, default_entry=duplicate, default=duplicate + row["padded"] - row["entry"]), self.assertRaises(ValueError):
            p.metadata(data)
        # Moving any address by one byte must invalidate the link evidence.
        for key in ("entry", "guard", "padded", "align16", "align32"):
            with patch.dict(row, {key: row[key] + 1}), self.assertRaises(ValueError):
                p.metadata(data)
        with patch.dict(row["padding"], align16=[5, 28]), self.assertRaises(ValueError):
            p.metadata(data)
        data["builds"]["padded"]["perf"] = data["builds"]["default"]["perf"]
        with self.assertRaises(ValueError):
            p.metadata(data)

    def test_trailing(self):
        """Keep all padding outside the function and before the next alignment."""
        asm = (".Lthread.sum:\n\tjmpq\t*%rax # TAILCALL\n.Lfunc_end1:\n"
               "\t.size\t.Lthread.sum, .Lfunc_end1-.Lthread.sum\n\t.cfi_endproc\n\t.p2align\t4\n")
        self.assertEqual(p.trailing(asm, {"thread.sum": 0}), asm)
        self.assertEqual(p.trailing(asm, {"thread.sum": 16}), asm.replace("\t.p2align", "\t.nops 16, 9\n\t.p2align"))
        # Reject fallthrough and changes to entry alignment.
        for code, count in ((asm.replace("jmpq", "callq"), 16), (asm, -16), (asm, 8)):
            with self.assertRaises(ValueError):
                p.trailing(code, {"thread.sum": count})

    def test_packing(self):
        """Replay the complete direct handler set and reject changed evidence."""
        data = self.evidence("packing")
        self.assertEqual(p.metadata(data), "packing")
        rows = data["addresses"]["guest"]
        row = rows["thread.div.s"]["restored"]
        # Tamper with one property at a time, including a valid but different digest.
        for key, bad in (("entry", row["entry"] + 16), ("offset", row["offset"] + 16), ("size", 59),
                         ("padding", 16), ("span", 95), ("following", "other"), ("sha256", "c" * 64)):
            with self.subTest(key=key), patch.dict(row, {key: bad}), self.assertRaises(ValueError):
                p.metadata(data)
        with patch.dict(data["builds"]["direct-next"]["perf"]["compiler"], xllc=["-O3"]), self.assertRaises(ValueError):
            p.metadata(data)
        del rows["thread.div.s"]
        with self.assertRaises(ValueError):
            p.metadata(data)

    def test_slots(self):
        """Count existing alignment once and leave exact multiples unchanged."""
        # Exercise both sides of the 64-byte boundary and an exact 32-byte slot.
        for size, span, pad32, pad64 in ((32, 32, 0, 32), (63, 64, 0, 0), (64, 64, 0, 0), (65, 80, 16, 48)):
            row = {"direct-next": dict(size=size, span=span)}
            self.assertEqual(p.extra_padding("slot32", row), pad32)
            self.assertEqual(p.extra_padding("slot64", row), pad64)
        data = self.evidence("slots")
        self.assertEqual(p.metadata(data), "slots")
        rows = data["addresses"]["guest"]
        last = max(rows.values(), key=lambda r: r["slot64"]["entry"])
        # An extra whole slot at the end preserves alignment and all entry deltas.
        with patch.dict(last["slot64"], span=192, padding=112), self.assertRaises(ValueError):
            p.metadata(data)
        with patch.dict(last["slot32"], sha256="d" * 64), self.assertRaises(ValueError):
            p.metadata(data)

    def test_entry_source(self):
        """Check that the only changed bytes belong to ready caller declarations."""
        original = Path("pvm/interpreter.xlls").read_bytes()
        self.assertEqual(p.entry_source(16), original)
        # Compare each edited declaration with the untouched checkout.
        for boundary in (32, 64):
            changed = set()
            lines = zip(original.splitlines(True), p.entry_source(boundary).splitlines(True), strict=True)
            # Ignore all untouched lines, including other aligned handlers.
            for old, new in lines:
                if old != new:
                    self.assertEqual(new, old.replace(b"align 16", f"align {boundary}".encode()))
                    changed.add(old.decode().split("@")[1].split("(")[0])
            self.assertEqual(changed, set(p.sites()) | p.EXCLUDED)

    def test_entry_replay(self):
        """Reject wrong alignment, duplicate entries and compiler changes."""
        data = self.evidence("entry")
        self.assertEqual(p.metadata(data), "entry")
        rows = data["addresses"]["perf"]
        row = rows["thread.div.s"]
        # A weaker alignment or a duplicate address invalidates the run.
        for arm, boundary in p.ENTRY.items():
            for value in (row[arm] + boundary // 2, rows["thread.sum"][arm]):
                with patch.dict(row, {arm: value}), self.assertRaises(ValueError):
                    p.metadata(data)
        info = data["builds"]["entry64"]["guest"]
        with patch.dict(info, interpreter="a" * 64), self.assertRaises(ValueError):
            p.metadata(data)
        args = info["compiler"]["xllc"]
        # Neither an assembly build nor a fallback to checkout imports is valid.
        for old, new in (("--emit=obj", "--emit=asm"), ("-Dpvm_direct_next", "-Dpvm_fusion"),
                         ("rx-pvm=build/entry64-test/pvm", "rx-pvm=pvm")):
            with patch.dict(info["compiler"], xllc=[new if x == old else x for x in args]), self.assertRaises(ValueError):
                p.metadata(data)

    def test_entry_commands(self):
        """Require each arm to compile the assigned bridge directly to its own object."""
        data = self.evidence("entry")
        # Cover all four commands independently on both bridges.
        for arm, boundary in p.ENTRY.items():
            root = "pvm" if boundary == 16 else f"build/{arm}-test/pvm"
            # Switching the input or output to the other bridge must fail replay.
            for src, other in (("guest", "perf"), ("perf", "guest")):
                info = data["builds"][arm][src]
                args = info["compiler"]["xllc"]
                with patch.dict(info, assembly="a" * 64), self.assertRaises(ValueError):
                    p.metadata(data)
                # Change one argument at a time without touching the backend evidence.
                for old, new in (("build", "test"), (f"rx-pvm={root}", "rx-pvm=other"), ("--emit=obj", "--emit=asm"),
                                 (f"verification/pvm/{src}.xlls", f"verification/pvm/{other}.xlls"),
                                 (f"/build/entry/{arm}-{src}.o", f"/build/entry/{arm}-{other}.o")):
                    changed = args.copy()
                    changed[changed.index(old)] = new
                    with self.subTest(arm=arm, src=src, old=old), patch.dict(info["compiler"], xllc=changed):
                        with self.assertRaises(ValueError):
                            p.metadata(data)

    def test_checked(self):
        """Keep both targets checked and unfused across eight alternating pairs."""
        # Verify the exact arm names and boundaries independently of the mode table.
        for mode, candidate, boundary in (("checked", "checked32", 32), ("checked64", "checked64", 64)):
            with self.subTest(mode=mode):
                self.check_checked(mode, candidate, boundary)

    def check_checked(self, mode, candidate, boundary):
        """Check the requested pair and reject weaker candidate alignment."""
        arms = p.MODES[mode]
        self.assertEqual(p.schedule(arms), [["default", candidate], [candidate, "default"]] * 4)
        self.check_report(mode, arms, "aarch64")
        # Reject mixed targets, changed alignment and either opt-in define.
        for arch in ("x86_64", "aarch64"):
            data = self.evidence(mode, arch)
            with self.assertRaises(ValueError):
                p.metadata(dict(data, arch="x86_64" if arch == "aarch64" else "aarch64"))
            row = data["addresses"]["guest"]["thread.div.s"]
            with patch.dict(row, {candidate: row[candidate] + boundary // 2}), self.assertRaises(ValueError):
                p.metadata(data)
            # Exercise each ordinary object command independently.
            for arm in arms:
                compiler = data["builds"][arm]["perf"]["compiler"]
                # Any extra define invalidates this source-only comparison.
                for flag in ("-Dpvm_fusion", "-Dpvm_direct_next"):
                    with patch.dict(compiler, xllc=[*compiler["xllc"], flag]), self.assertRaises(ValueError):
                        p.metadata(data)

    def test_report(self):
        """Exercise every launch and comparison in each mode."""
        # All selectors must reconstruct the complete comparison.
        for mode, arms in p.MODES.items():
            with self.subTest(mode=mode):
                self.check_report(mode, arms)

    def check_report(self, mode, arms, arch="x86_64"):
        """Simulate all checked launches, including both Doom guests and warmups."""
        def sample(args, **kwargs):
            driver, mode, engine, case = args
            self.assertEqual((mode, engine), ("sample", "rx"))
            arm = driver.name.rsplit("-", 1)[0]
            scale = 2 ** arms.index(arm)
            times = [1000, 2000, 99000, 99000] + [3000] * 10
            return "\n".join(f"rx,{case},{i},0,{t * scale}" for i, t in enumerate(times))

        data = self.evidence(mode, arch)
        cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
        with patch("subprocess.check_output", side_effect=sample) as calls:
            for src, inputs in (("perf", cases), ("guest", guests.CASES)):
                data[src] = p.maps.ordered_series(src, inputs, None, Path("test"), p.schedule(arms))
        self.assertEqual(calls.call_count, 352 if mode in p.CHECKED_MODES else 704)
        text = p.summary(data)
        contrasts = 1 if mode in p.CHECKED_MODES else 6
        self.assertEqual(text.count("Geometric mean"), contrasts)
        self.assertEqual(text.count("(0/8)"), contrasts * 22 * 3)
        self.assertEqual(text.count("3.000 → 6.000 · 2.0000×" if mode in p.CHECKED_MODES else "3.000 → 24.000 · 8.0000×"), 22)
        # Check the totals unique to each padding experiment.
        if mode in p.CHECKED_MODES:
            self.assertIn(f"default → {arms[1]}", text)
            self.assertIn(f"16 and {arms[1][-2:]} bytes", text)
            self.assertIn("aarch64" if arch == "aarch64" else "x86-64-v3", text)
        elif mode == "entry":
            self.assertIn("82 verified entries per bridge", text)
            self.assertIn("entry32 → entry64", text)
        elif mode == "slots":
            self.assertIn("| perf | slot32 | 1312 | 82 |", text)
            self.assertIn("| guest | slot64 | 3936 | 82 |", text)
            self.assertIn("slot32 → slot64", text)
        elif mode == "packing":
            self.assertIn("| perf | plus16 | 1312 | 82 |", text)
            self.assertIn("direct-next → restored", text)
        elif mode == "alignment":
            self.assertIn("| perf | align16 | 380 | 2052 | 0 |", text)
            self.assertIn("padded → align32", text)
        data["guest"]["order"][1].reverse()
        with self.assertRaises(ValueError):
            p.summary(data)
