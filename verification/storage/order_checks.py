# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent comparison counts and adversarial inputs for the exact key permutation."""

import ctypes as c

from incremental import require
from prefix import le, tip


def sort_cost(keys):
    """Count comparisons recursively using the final power-of-two run boundary."""
    # A singleton or empty run requires no merge.
    if len(keys) < 2:
        return 0
    split = 1 << ((len(keys) - 1).bit_length() - 1)
    left, right = keys[:split], keys[split:]
    # The last comparison consumes the last member of the run with smaller maximum.
    bound = min(max(left), max(right))
    return sort_cost(left) + sort_cost(right) + sum(k <= bound for k in keys)


def costs(h, count):
    """Compute search depths independently of the chronological native permutation."""
    keys = [v.target[:32] for v in h.versions[:count]]
    ordered = sorted(keys)
    depth = {}
    pending = [(0, count, 1)]
    # Visit each midpoint once and assign the number of comparisons for an exact hit.
    while pending:
        lo, hi, n = pending.pop()
        # Empty intervals contain no hit.
        if lo == hi:
            continue
        mid = (lo + hi) // 2
        depth[ordered[mid]] = n
        pending.extend(((lo, mid, n + 1), (mid + 1, hi, n + 1)))
    links = sum(depth[row[97:129]] for row in h.entries[1:count])
    ancestors = 0
    # The immediate parent was already found by the link lookup on a switch.
    for i, v in enumerate(h.versions[:count]):
        # A nonconsecutive path requires a search for each earlier ancestor.
        if len(v.path) > 1 and v.path[-2] != i - 1:
            ancestors += sum(depth[keys[j]] for j in v.path[:-2])
    return sort_cost(keys), links, ancestors


def permutation(lib):
    """Require exact ordinals on shared prefixes, short final runs and hostile orderings."""
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_order.argtypes = [ptr, size, size, ptr, size, ptr]
    lib.rx_order.restype = c.c_bool

    limit = lib.rx_stream_limit()

    def query(keys, target, valid=True, width=None):
        """Supply bounded bytes and compare both the ordinal and the sort count."""
        data = b"".join(keys)
        length = len(data) if width is None else width
        out = (size * 4)()
        ok = lib.rx_order(data, length, len(keys), target, len(target), out)
        require(ok == valid, ("sort acceptance", len(keys)))
        # A failed sort cannot yield a lookup result.
        if valid:
            expected = keys.index(target) if target in keys else len(keys)
            require(out[0] == expected and out[1] == sort_cost(keys), "wrong permutation")
            require(out[2] <= len(keys).bit_length() and out[3] == 24 + 2 * limit, "lookup or workspace bound")

    keys = [i.to_bytes(32, "big") for i in range(limit + 1)]
    # Vary only the low bytes and exercise empty, singleton, nonpower and full boundaries.
    for n in (0, 1, 3, 7, 33, 999, 1024, limit - 1, limit):
        values = keys[:n:2] + keys[1:n:2][::-1]
        # Check both ends, an interior position and a miss above every candidate.
        for key in (keys[0], keys[n // 2], keys[max(0, n - 1)], keys[n]):
            query(values, key)
    query(keys, keys[0], False)
    query(keys[:limit - 1] + [keys[0]], keys[0], False)
    query(keys[:3], keys[0], False, 95)
    query(keys[:3], keys[0][:31])
    query(keys[:3], keys[0] + bytes(1))


def invalid_journals(case, reject):
    """Rebuild the last header and accepted entry so the changed log remains sealed."""
    h = case.old
    disk = h.directory / "db"
    count = 11
    original = (disk / "log").read_bytes()
    start = int.from_bytes(h.tips[count - 1][109:117], "little")
    last = h.entries[count - 1]
    # Duplicate a distant key and exercise invalid tag semantics and key widths.
    for tag, key in ((0, h.entries[0][:32]), (1, last[:32]), (0, last[:31]), (0, last[:32] + b"x")):
        record = case.records[count - 1]
        payload = bytes([tag]) + le(len(key)) + key + le(len(record)) + record
        header = tip(h.identity, count, start + 213 + len(payload), h.tips[count - 1][-32:], payload)
        (disk / "log").write_bytes(original[:start] + header + payload)
        (disk / "tip").write_bytes(header)
        row = key + last[32:] if len(key) == 32 else last
        reject(count, rows=b"".join(h.entries[:count - 1]) + row, expected=header)
    (disk / "log").write_bytes(original)
    (disk / "tip").write_bytes(h.tips[count])
    rows = b"".join(h.entries[:count])
    # The sorted prefix includes self and future rows. Neither can be a signed parent.
    for parent in (h.entries[3][:32], h.entries[8][:32], b"\xff" * 32):
        reject(count, rows=rows[:3*169+97] + parent + rows[3*169+129:])
