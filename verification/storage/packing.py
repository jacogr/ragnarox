#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Model logical trie groups independently of the physical store and caches."""

import argparse
from collections import Counter
from hashlib import blake2b, sha256
import json
from pathlib import Path

from payload import sweep, traces, verify

WIDTHS = (4, 5, 6)
PAGE = 4096
HEADER = 64
NODE = 64


def tree(rows):
    """Return a root and every raw node indexed by a leading one and its path."""
    items = sorted((int.from_bytes(key, "big"), value) for key, value in rows.items())
    nodes = {}

    def visit(lo, hi, index):
        """Rebuild the Gray Paper v0.8.1 binary partition in MSB-first order."""
        # Empty children have no physical node.
        if lo == hi:
            return bytes(32)
        # A leaf stores its entire key, including any shared prefix.
        if hi - lo == 1:
            key, value = items[lo]
            # Values longer than the inline area contribute their digest.
            if len(value) > 32:
                tag, body = 192, blake2b(value, digest_size=32).digest()
            # Preserve the embedded length even for an empty value.
            else:
                tag, body = 128 + len(value), value.ljust(32, b"\0")
            node = bytes([tag]) + key.to_bytes(31, "big") + body
        # The leading one in the index marks the path length.
        else:
            bit = 1 << (248 - index.bit_length())
            split = lo
            # Sorted zero-bit keys form the complete left partition.
            while split < hi and not items[split][0] & bit:
                split += 1
            left = visit(lo, split, 2 * index)
            right = visit(split, hi, 2 * index + 1)
            node = bytes([left[0] & 127]) + left[1:] + right
        nodes[index] = node
        return blake2b(node, digest_size=32).digest()

    # Break the recursive closure cycle promptly so earlier maps do not
    # accumulate in worker RSS while later versions are being measured.
    root = visit(0, len(items), 1)
    del visit
    return root, nodes


def pack(groups):
    """Pack intact sparse groups in depth and prefix order, closing each step."""
    pages = free = 0
    # Heap indices sort first by depth and then by unsigned prefix.
    for index in sorted(groups):
        need = HEADER + NODE * groups[index]
        # No splitting or overflow pages are allowed by this model.
        if need > PAGE:
            raise ValueError("group exceeds page capacity")
        # Abandon the previous page's remaining slack.
        if need > free:
            pages += 1
            free = PAGE
        free -= need
    return pages


def changes(before, after, width):
    """Compare every location, including vacated slots and moved leaves."""
    def group(i):
        """Drop the path suffix below the aligned group root."""
        return i >> ((i.bit_length() - 1) % width)

    dirty = {i for i in before.keys() | after.keys() if before.get(i) != after.get(i)}
    groups = Counter(map(group, after))
    changed = set(map(group, dirty))
    writes = {g: groups[g] for g in changed if g in groups}
    return groups, writes, changed - groups.keys()


def model(before, after):
    """Count surviving group rewrites and retirements for each group height."""
    # Compare identical transitions for every group height.
    for width in WIDTHS:
        groups, writes, retired = changes(before, after, width)
        yield width, Counter(nodes=len(after), groups=len(groups), slots=len(groups) * (2**width - 1),
                             retired=len(retired), rewritten=len(writes),
                             sparse_bytes=HEADER * len(writes) + NODE * sum(writes.values()),
                             sparse_pages=pack(writes), full_pages=pack(groups))


def corpus(directory):
    """Check all JSON snapshots against the family pins and posterior roots."""
    totals = {w: Counter() for w in WIDTHS}
    # Each family starts a separate history with its own genesis.
    for family, (steps, pin) in sweep.FAMILIES.items():
        checks = sweep.manifest(directory, family, steps, pin)

        def read(name):
            """Recheck the file immediately before parsing."""
            path = f"traces/{family}/{name}.json"
            return json.loads(traces.checked(directory, path, checks[path]))

        rows, root = verify.snapshot(read("genesis")["state"])
        actual, previous = tree(rows)
        # Validate genesis but exclude its initial writes.
        if actual != root:
            raise ValueError(f"{family}: genesis root mismatch")
        # Compare consecutive versions without carrying physical pages forward.
        for step in range(1, steps + 1):
            data = read(f"{step:08}")
            # Check the transition's parent before measuring changed locations.
            if verify.snapshot(data["pre_state"]) != (rows, root):
                raise ValueError(f"{family}/{step}: discontinuous state")
            rows, root = verify.snapshot(data["post_state"])
            actual, nodes = tree(rows)
            # Never include a layout that fails the pinned commitment.
            if actual != root:
                raise ValueError(f"{family}/{step}: posterior root mismatch")
            # Sum page counts after rounding each transition separately.
            for width, metrics in model(previous, nodes):
                totals[width].update(metrics)
            previous = nodes
    return totals


def skew():
    """Vary common prefix length independently of mutation batch size."""
    # Use a deterministic high-entropy suffix and skip duplicate suffixes.
    for prefix in (0, 8, 24, 28):
        rows = {}
        i = 0
        # Short suffixes can collide before the target cardinality.
        while len(rows) < 4096:
            suffix = sha256(i.to_bytes(4, "little")).digest()[:31-prefix]
            rows[bytes(prefix) + suffix] = b"a"
            i += 1
        _, original = tree(rows)
        # Replace values in generator order to avoid lexicographic clustering.
        for count in (1, 64, 512):
            updated = rows | dict.fromkeys(list(rows)[:count], b"b")
            _, nodes = tree(updated)
            yield prefix, count, {w: m["sparse_pages"] for w, m in model(original, nodes)}


# Keep the entire measurement outside normal PR checks.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(corpus(args.directory), sort_keys=True))
    # Report synthetic workloads separately from authenticated trace totals.
    for prefix, count, pages in skew():
        print(f"shared_bytes={prefix} replacements={count} sparse_pages={pages}")
