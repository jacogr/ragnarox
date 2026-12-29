# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check placement gates and the four-arm report without timing any code."""

from collections import Counter
from itertools import permutations
from pathlib import Path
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

    def test_report(self):
        """Simulate all checked launches, including both Doom guests and warmups."""
        def sample(args, **kwargs):
            driver, mode, engine, case = args
            self.assertEqual((mode, engine), ("sample", "rx"))
            arm = driver.name.rsplit("-", 1)[0]
            scale = 2 ** p.ARMS.index(arm)
            times = [1000, 2000, 99000, 99000] + [3000] * 10
            return "\n".join(f"rx,{case},{i},0,{t * scale}" for i, t in enumerate(times))

        data = dict(schema=bench.SCHEMA, windows=bench.INDICES, revision="test", cpu="test")
        cases = [s.split()[0] for s in bench.FIXTURE.read_text().splitlines() if not s.startswith("#")]
        with patch("subprocess.check_output", side_effect=sample) as calls:
            for src, inputs in (("perf", cases), ("guest", guests.CASES)):
                data[src] = p.maps.ordered_series(src, inputs, None, Path("test"), p.schedule())
        self.assertEqual(calls.call_count, 704)
        text = p.summary(data)
        self.assertEqual(text.count("Geometric mean"), 6)
        self.assertEqual(text.count("(0/8)"), 6 * 22 * 3)
        self.assertEqual(text.count("3.000 → 24.000 · 8.0000×"), 22)
        data["guest"]["order"][1].reverse()
        with self.assertRaises(ValueError):
            p.summary(data)
