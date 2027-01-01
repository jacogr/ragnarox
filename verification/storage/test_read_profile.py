# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline controls for the read profile's event accounting and site selection."""

from collections import defaultdict
import unittest

from read_profile import ROW, SITES, decode, instrument


class ReadProfile(unittest.TestCase):
    """Reject partial, ambiguous and malformed instrumentation."""

    def test_accounting(self):
        """One synthetic tick between events makes exclusive attribution exact."""
        # Cover the full stride, including the checkpoint-only path.
        for count in range(1, 9):
            tags = (1, -1) + ROW * count + (11, -11)
            words = [value for i, tag in enumerate(tags) for value in (tag, i)]
            elapsed = len(tags) + 10
            total, rows = decode(words, count, elapsed)
            self.assertEqual(sum(total.values()), elapsed)
            self.assertEqual(total["reset"], 1)
            self.assertEqual(total["view"], 1)
            self.assertEqual(total["host"], elapsed - 2 - count * (len(ROW) - 1))
            self.assertEqual(total["apply"], 4 * count)
            self.assertEqual(total["row"], 6 * count)
            # Each child is charged once, never again to the row or apply residual.
            for row in rows:
                self.assertEqual(sum(row.values()), len(ROW) - 1)
                self.assertEqual(row["transfer"], 1)
                self.assertEqual(row["arena"], 1)
            reversed_clock = words.copy()
            reversed_clock[5] = 0
            # A matching count alone cannot validate a trace.
            for invalid in (words[:-2], words[2:], words[::-1], reversed_clock, words + words):
                with self.assertRaises(ValueError):
                    decode(invalid, count, elapsed)
            with self.assertRaises(ValueError):
                decode(words, count, 1)

    def test_changed_sites(self):
        """Require one typed call per planned site and one successful view exit."""
        bodies = defaultdict(list)
        # Generate only the structural subset needed by the scratch transformation.
        for owner, callee, _, result, args in SITES:
            operands = ", ".join(t + " %x" for t in args.split())
            bodies[owner].append(f"  call {result} @{callee}({operands})\n")
        bodies["rx_materialize"] = ["  call i1 @view.range()\n"] * 2
        text = "".join(f"define i1 @{owner}() {{\n{''.join(body)}  ret i1 true\n}}\n"
                       for owner, body in bodies.items())
        traced = instrument(text)
        self.assertEqual(traced.count("@rx_mark("), 2 * len(SITES) + 2)
        self.assertEqual("".join(line for line in traced.splitlines(True) if "@rx_mark(" not in line), text)
        # Never silently miss a renamed call, extra site or changed signature.
        for bad in (text.replace("@file.read(", "@other("), text + text,
                    text.replace("i64 @lseek(", "i32 @lseek("),
                    text.replace("i32 %x", "ptr %x"), text.replace("@view.range(", "@other(")):
            with self.assertRaises(ValueError):
                instrument(bad)


# These small checks need no native build or timing session.
if __name__ == "__main__":
    unittest.main()
