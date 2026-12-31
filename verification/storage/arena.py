#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare native incremental and full commitments across retained Tiny versions."""

import argparse
from collections import Counter
import ctypes as c
from hashlib import blake2b
import json
from pathlib import Path
import tempfile
from time import perf_counter_ns

from checkpoint import BUILD, latency, restore
from packing import tree
from payload import sweep, traces, transitions, verify

SIZE = c.c_uint64
CAPACITY = 524288


class Change(c.Structure):
    """Native edit with a borrowed value."""

    _fields_ = [("row", verify.Entry), ("remove", c.c_bool)]


class Row(c.Structure):
    """Expose the borrowed pointer without C string conversion."""

    _fields_ = [("key", c.c_uint8 * 31), ("data", c.c_void_p), ("length", SIZE)]


class Cell(c.Structure):
    """Inspect actual allocated cells and references on LP64 hosts."""

    _fields_ = [("raw", c.c_uint8 * 64), ("identity", c.c_uint8 * 32),
                ("left", SIZE), ("right", SIZE), ("row", Row)]


def bridge(out, level):
    """Bind both native operations and verify host array strides."""
    lib = verify.build_library(out, Path(__file__).with_suffix(".xlls"), [], level=level)
    ptr = c.c_void_p
    lib.rx_cell_size.restype = lib.rx_change_size.restype = SIZE
    # Reject incompatible array layouts before any native edit.
    if lib.rx_cell_size() != c.sizeof(Cell) or lib.rx_change_size() != c.sizeof(Change):
        raise ValueError("unexpected native layout")
    lib.rx_full.argtypes = [ptr, SIZE, ptr, ptr]
    lib.rx_edit.argtypes = [ptr, SIZE, ptr, SIZE, ptr, SIZE, ptr, ptr]
    lib.rx_full.restype = lib.rx_edit.restype = c.c_bool
    return lib


def inspect(cells, used, index, rows, expected):
    """Check all reachable raw paths, leaf values and full child identities."""
    root, nodes = tree(rows)
    # The independent map must agree with the trace before checking the arena.
    if root != expected or index >= used or bytes(cells[index].identity) != root:
        raise ValueError("root mismatch")
    seen = set()
    stack = [(index, 1)]
    # Visit every present prefix and check every empty child.
    while stack:
        at, position = stack.pop()
        # A zero child must correspond to an absent reference prefix.
        if not at:
            # Empty subtrees contribute no cells.
            if position in nodes:
                raise ValueError("missing subtree")
            continue
        cell = cells[at]
        raw = bytes(cell.raw)
        # Shared cells between versions are legal, repeated cells within one are not.
        if at in seen or raw != nodes[position] or max(cell.left, cell.right) >= at:
            raise ValueError("invalid cell or path")
        seen.add(at)
        # Compare full digests including the high bit masked in left references.
        if bytes(cell.identity) != blake2b(raw, digest_size=32).digest():
            raise ValueError("bad identity")
        # A terminal node resolves to the exact original payload.
        if raw[0] & 128:
            key = bytes(cell.row.key)
            # Check bounds against known lengths before following borrowed pointers.
            if cell.left or cell.right or key != raw[1:32] or cell.row.length != len(rows[key]):
                raise ValueError("bad leaf")
            # Read through the retained reference after later updates.
            if c.string_at(cell.row.data, cell.row.length) != rows[key]:
                raise ValueError("value mismatch")
        # Follow both child indices to compare every path.
        else:
            stack.extend(((cell.left, position * 2), (cell.right, position * 2 + 1)))
    return seen


def measure(lib, directory, family, totals, full_times, edit_times):
    """Keep the entire family pinned and revisit the previous root after edits."""
    steps, pin = sweep.FAMILIES[family]
    checks = sweep.manifest(directory, family, steps, pin)
    name = f"traces/{family}/genesis.json"
    genesis = json.loads(traces.checked(directory, name, checks[name]))
    initial, first = verify.snapshot(genesis["state"])
    cells = (Cell * CAPACITY)()
    used, parent, live, retained = SIZE(), 0, set(), []
    previous, prior = {}, bytes(32)
    payload = 0

    def versions():
        """Yield genesis followed by every verified posterior in order."""
        yield initial, first
        # Decode complete maps independently of the edit operation.
        for full, _, _ in transitions(directory, family):
            rows = {}
            root = restore(full, rows, False)
            yield rows, root

    # Genesis seeds the arena and is excluded from paired timing samples.
    for step, (rows, root) in enumerate(versions()):
        keys = sorted(k for k in previous.keys() | rows.keys() if previous.get(k) != rows.get(k))
        entries = verify.array([(k, rows.get(k, b"")) for k in keys])
        edits = (Change * len(keys))(*(Change(row, k not in rows) for row, k in zip(entries, keys)))
        retained.append(entries)
        added = sum(len(rows[k]) for k in keys if k in rows)
        payload += added
        # The host retains all put buffers, including values replaced later.
        if step:
            totals["put_payload_bytes"] += added
            totals["retired_payload_bytes"] += sum(len(previous[k]) for k in keys if k in previous)
        # Genesis contributes to retention but is outside the update timings.
        else:
            totals["genesis_payload_bytes"] += added
        all_rows = verify.array(sorted(rows.items()))
        order = (SIZE * len(rows))()
        out = SIZE()
        start = used.value or 1
        args = (cells, CAPACITY, c.byref(used), parent, edits, len(keys), root, c.byref(out))
        # Alternate call order with all host preparation outside the timers.
        for incremental in (bool(step % 2), not step % 2):
            call = lib.rx_edit if incremental else lib.rx_full
            inputs = args if incremental else (all_rows, len(rows), order, root)
            begin = perf_counter_ns()
            ok = call(*inputs)
            elapsed = perf_counter_ns() - begin
            # A failed commitment invalidates the run.
            if not ok:
                raise ValueError(f"{family}/{step}: commitment failed")
            # Exclude genesis from both distributions.
            if step:
                (edit_times if incremental else full_times).append(elapsed)
        current = inspect(cells, used.value, out.value, rows, root)
        # The suffix must contain precisely the newly reachable cells.
        if current - live != set(range(start, used.value)):
            raise ValueError("unreachable allocations")
        # Recheck the preceding version and simulate exhaustion on a sibling attempt.
        if step:
            # Every prior cell must remain reachable through the old handle.
            if inspect(cells, used.value, parent, previous, prior) != live:
                raise ValueError("parent changed")
            totals["full_nodes"] += len(current)
            totals["allocated_cells"] += used.value - start
            totals["retired_cells"] += len(live - current)
            totals["reused_cells"] += len(live & current)
            # Force failure one cell short, preserving the committed extent and output.
            if used.value > start:
                limit = used.value * 2 - start - 1
                extent, sentinel = SIZE(used.value), SIZE(CAPACITY)
                # Refuse to pass a fabricated capacity larger than the backing array.
                if limit > CAPACITY:
                    raise ValueError("insufficient failure scratch")
                ok = lib.rx_edit(cells, limit, c.byref(extent), parent, edits, len(keys), root, c.byref(sentinel))
                # Failed retries must not publish a handle or consume cells.
                if ok or extent.value != used.value or sentinel.value != CAPACITY:
                    raise ValueError("rollback failed")
                totals["rollbacks"] += 1
        # Count genesis separately for retained history accounting.
        else:
            totals["genesis_cells"] += len(current)
        live, parent, previous, prior = current, out.value, rows, root
    totals["retained_payload_bytes"] += payload
    totals["final_payload_bytes"] += sum(map(len, previous.values()))
    totals["peak_family_payload_bytes"] = max(totals["peak_family_payload_bytes"], payload)
    totals["retained_cells"] += used.value - 1
    totals["final_live_cells"] += len(live)
    totals["peak_used_cells"] = max(totals["peak_used_cells"], used.value)


def run(directory, level):
    """Report cell storage separately from borrowed payloads and physical writes."""
    totals, full, edits = Counter(), [], []
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        lib = bridge(Path(tmp), level)
        # Release each family's arena before allocating the next.
        for family in sweep.FAMILIES:
            measure(lib, directory, family, totals, full, edits)
    size = c.sizeof(Cell)
    storage = {k[:-6] + "_bytes": v * size for k, v in totals.items() if k.endswith("_cells")}
    return dict(level=level, targets=len(full), full_ns=latency(full), incremental_ns=latency(edits),
                cell_bytes=size, reserved_bytes=CAPACITY * size, **storage, **totals)


# Run only on explicit request outside PR CI.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--level", required=True, choices=("0", "3"))
    args = parser.parse_args()
    print(json.dumps(run(args.directory, "-O" + args.level), sort_keys=True))
