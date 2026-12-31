# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline regressions for the logical prefix packing model."""

from collections import Counter, defaultdict
from hashlib import blake2b
import unittest

from packing import WIDTHS, changes, pack, tree


def reference(rows):
    """Build complete node maps bottom up from unique binary string prefixes."""
    keys = {f"{int.from_bytes(k, 'big'):0248b}": k for k in rows}
    counts = Counter(k[:i] for k in keys for i in range(249))
    nodes = {}
    # Start each leaf at its shortest unique prefix.
    for bits, key in keys.items():
        path = next(bits[:i] for i in range(249) if counts[bits[:i]] == 1)
        value = rows[key]
        # The regression uses only inline values.
        if len(value) > 32:
            raise ValueError("expected an inline value")
        nodes[path] = bytes([128 + len(value)]) + key + value.ljust(32, b"\0")

    def child(path):
        """Return the complete child identity or the zero identity."""
        # Missing siblings are implicit in the map.
        if path not in nodes:
            return bytes(32)
        return blake2b(nodes[path], digest_size=32).digest()

    # Build all shared prefixes only after both child identities are available.
    for path in sorted((p for p, n in counts.items() if n > 1), key=len, reverse=True):
        left = int.from_bytes(child(path + "0"), "big") % (1 << 255)
        nodes[path] = left.to_bytes(32, "big") + child(path + "1")
    return nodes


def grouped(nodes, width):
    """Materialize complete group contents independently of node differencing."""
    groups = defaultdict(dict)
    # Keep suffixes as slot identities even when a group becomes sparse.
    for path, node in nodes.items():
        end = len(path) // width * width
        groups[int("1" + path[:end], 2)][path[end:]] = node
    return groups


class PrefixChanges(unittest.TestCase):
    """Check exact group identities in both directions across a split."""

    def compare(self, before, after, width):
        """Compare every raw node and the resulting logical writes and releases."""
        old, new = reference(before), reference(after)
        _, a = tree(before)
        _, b = tree(after)
        self.assertEqual(a, {int("1" + k, 2): v for k, v in old.items()})
        self.assertEqual(b, {int("1" + k, 2): v for k, v in new.items()})
        original, current = grouped(old, width), grouped(new, width)
        groups, writes, retired = changes(a, b, width)
        self.assertEqual(groups, {g: len(v) for g, v in current.items()})
        self.assertEqual(writes, {g: len(v) for g, v in current.items() if v != original.get(g)})
        self.assertEqual(retired, original.keys() - current.keys())
        return writes, retired

    def test_sibling_moves_across_group_boundary(self):
        """A split creates two child groups, deletion retires both."""
        one = {bytes(31): b""}
        # Place the first divergent bit immediately before each group boundary.
        for width in WIDTHS:
            two = one | {bytes([1 << (8 - width)]) + bytes(30): b"new"}
            children = {1 << width, (1 << width) + 1}
            writes, retired = self.compare(one, two, width)
            self.assertEqual(writes.keys(), children | {1})
            self.assertFalse(retired)
            writes, retired = self.compare(two, one, width)
            self.assertEqual(writes, {1: 1})
            self.assertEqual(retired, children)

    def test_long_split_and_complete_release(self):
        """Exercise multi-page splits, vacated slots and the last deletion."""
        one = {bytes(31): b"old"}
        two = one | {bytes(30) + b"\x01": b"new"}
        # A 247-bit prefix exceeds one packed page at every tested height.
        for width in WIDTHS:
            writes, _ = self.compare(one, two, width)
            self.assertGreater(pack(writes), 1)
            _, retired = self.compare(two, one, width)
            self.assertEqual(retired, writes.keys() - {1})
            self.assertEqual(self.compare(one, {}, width), ({}, {1}))
            self.assertEqual(self.compare(two, two, width), ({}, set()))

    def test_page_capacity(self):
        """A six-level group can exactly fill one page with its header."""
        self.assertEqual(pack({1: 63}), 1)
        self.assertEqual(pack({1: 63, 64: 1}), 2)
        with self.assertRaises(ValueError):
            pack({1: 64})


# Run only on explicit invocation outside the PR test tree.
if __name__ == "__main__":
    unittest.main()
