#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Attribute verified RXD1 lookup work without changing the deployed code."""

import argparse
from collections import Counter, defaultdict
import ctypes as c
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from time import perf_counter_ns

from growth import capture
from incremental import BUILD, bind_path, latency, require
from matched import bind_library
from prefix_pair import bind
from reopen import bind_reader
from startup import fixtures, study, verify_journal, worker


# One nested event sequence per row. Positive tags enter and negative tags exit.
NAMES = ("", "reset", "row", "find", "seek", "transfer", "value", "apply",
         "checksum", "wire", "arena", "view")
ROW = (2, 3, -3, 4, -4, 5, -5, 6, -6, 7, 8, -8, 9, -9, 10, -10, -7, -2)
SITES = (
    ("rx_start", "delta.start", 1, "i1", "%Slice ptr"),
    ("rx_step", "delta.get", 2, "i1", "ptr ptr ptr %Slice %Slice"),
    ("prefix.read", "prefix.find", 3, "i1", "ptr %Slice %Slice"),
    ("bounded.read", "bounded.find", 3, "i64", "ptr %Slice"),
    ("prefix.read", "prefix.matches", 6, "i1", "%Slice %Slice"),
    ("bounded.read", "blake2b.256", 6, "void", "%Slice ptr"),
    ("delta.get", "delta.apply", 7, "i1", "ptr ptr %Slice %Slice"),
    ("delta.apply", "catalog.payload", 8, "i1", "ptr %Slice"),
    ("delta.apply", "blake2b.256", 9, "void", "%Slice ptr"),
    ("delta.apply", "arena.apply", 10, "i1", "ptr i64 %Slice ptr ptr"),
) + tuple((owner, callee, tag, result, args) for owner in ("prefix.read", "bounded.read")
          for callee, tag, result, args in (("lseek", 4, "i64", "i32 i64 i32"),
                                            ("file.read", 5, "i1", "i32 %Slice")))


def mark(tag):
    """Emit a single LLVM call without renumbering existing SSA values."""
    return f"\tcall void @rx_mark(i64 {tag})\n"


def instrument(text):
    """Insert markers only at unique, typed native sites in the scratch expansion."""
    lines = text.splitlines(keepends=True)
    before, after = {}, {}

    def bounds(owner):
        """Refuse renamed, duplicated or incomplete functions."""
        starts = [i for i, line in enumerate(lines) if line.startswith("define ") and f"@{owner}(" in line]
        require(len(starts) == 1, ("definition", owner))
        start = starts[0]
        end = lines.index("}\n", start)
        return start, end

    # Every selected call is a single direct instruction with simple SSA operands.
    for owner, callee, tag, result, args in SITES:
        start, end = bounds(owner)
        hits = [i for i in range(start, end) if f"@{callee}(" in lines[i]]
        require(len(hits) == 1, ("call count", owner, callee))
        at = hits[0]
        call = lines[at].strip()
        match = re.fullmatch(r"(?:%[\w.]+ = )?call " + result + " @" + re.escape(callee) + r"\(([^()]*)\)", call)
        require(match is not None, ("unexpected call", call))
        types = [arg.split()[0] for arg in match[1].split(",")]
        require(types == args.split(), ("signature", owner, callee, types))
        before[at], after[at] = mark(tag), mark(-tag)
    # Include the ordered view and both range checks, including empty states.
    start, end = bounds("rx_materialize")
    entry = next(i for i in range(start, end) if lines[i].rstrip().endswith("{"))
    success = [i for i in range(entry, end) if lines[i].strip() == "ret i1 true"]
    require(len(success) == 1 and sum("@view.range(" in s for s in lines[entry:end]) == 2,
            "changed materialization")
    before[entry + 1], before[success[0]] = mark(11), mark(-11)
    require(len(before) == len(SITES) + 2 and len(after) == len(SITES), "overlapping markers")
    return "".join(before.get(i, "") + line + after.get(i, "") for i, line in enumerate(lines))


def build(root):
    """Compile both images from one expansion, with identical flags and SQLite object."""
    source = Path(__file__).with_suffix(".xlls")
    control, traced = root / "control.ll", root / "traced.ll"
    subprocess.run([BUILD.parent / "tools/native-xllc", "expand", source, "-o", control], check=True,
                   cwd=BUILD.parent)
    traced.write_text(instrument(control.read_text()))
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    # Preserve the unmodified expansion as the paired control.
    for ir in (control, traced):
        subprocess.run([clang, mode, "-O3", "-fPIC", ir, BUILD / "storage/sqlite3.o",
                        "-o", ir.with_suffix(".so")], check=True)


def image_ids(root):
    """Fingerprint the exact offline pair that passed preparation."""
    return {name: sha256((root / name).read_bytes()).hexdigest()
            for name in ("control.ll", "traced.ll", "control.so", "traced.so")}


def load_library(image):
    """Bind the normal writer and readers plus the recorder ABI."""
    lib = bind_reader(bind_path(bind(bind_library(c.CDLL(str(image))))))
    lib.rx_trace_start.argtypes = lib.rx_trace_clock.argtypes = []
    lib.rx_trace_start.restype = lib.rx_trace_clock.restype = None
    lib.rx_trace_stop.argtypes = [c.POINTER(c.c_int64)]
    lib.rx_trace_stop.restype = c.c_int64
    return lib


def decode(words, count, elapsed):
    """Check exact trace order and assign every nested nanosecond to one exclusive span."""
    expected = (1, -1) + ROW * count + (11, -11)
    require(tuple(words[::2]) == expected and len(words) == 2 * len(expected), "trace coverage")
    total, rows, stack = Counter(), [], []
    last = words[1]
    # At every transition charge elapsed time to the innermost active span.
    for tag, stamp in zip(words[::2], words[1::2], strict=True):
        require(stamp >= last, "nonmonotonic trace")
        # Gaps between native operations belong to host and dispatch residual.
        if stack:
            delta = stamp - last
            key = NAMES[stack[-1]]
            total[key] += delta
            # Only row work is classified by repeated fetch and checkpoint role.
            if stack[0] == 2:
                rows[-1][key] += delta
        # A new row always begins outside all previous spans.
        if tag == 2:
            rows.append(Counter())
        # Preserve nesting even when clock resolution yields equal timestamps.
        if tag > 0:
            stack.append(tag)
        # Reject unbalanced or overlapping calls.
        else:
            require(stack.pop() == -tag, "span nesting")
        last = stamp
    require(not stack and last - words[1] <= elapsed and len(rows) == count, "span coverage")
    total["host"] = elapsed - sum(total.values())
    require(total["host"] >= 0, "negative host residual")
    return total, rows


class Observer:
    """Collect event costs and independently verify every lookup after the timer."""

    def __init__(self, lib, traced):
        """Use identical fixed observer storage on both sides."""
        self.lib, self.traced = lib, traced
        self.words = (c.c_int64 * 400)()
        self.spans, self.work = defaultdict(Counter), defaultdict(Counter)
        self.seen, self.answers = set(), sha256()
        self.requests = 0

    def allocated(self, path, elapsed):
        """Keep allocation wall time and capacities separate from observed occupancy."""
        self.setup = elapsed
        self.buffers = {name: c.sizeof(getattr(path, name)) for name in
                        ("path", "cells", "storage", "edits", "rows", "wire", "used")}
        self.high = Counter()

    def start(self):
        """Arm only around the original lookup, excluding the oracle and admission."""
        self.lib.rx_trace_start()

    def finish(self, source, refs, path, index, elapsed):
        """Validate one completed path and classify every successful fetch."""
        n = self.lib.rx_trace_stop(self.words)
        route = path.versions[index].path
        phase = "remaining" if self.requests else "first"
        spans = self.spans[phase]
        # Never silently collapse an incomplete trace into a control.
        if self.traced:
            require(0 < n <= len(self.words), "trace capacity")
            costs, rows = decode(self.words[:n], len(route), elapsed)
            spans.update(costs)
        # The paired image must not contain any selected marker.
        else:
            require(n == 0, "instrumented control")
        start = perf_counter_ns()
        parts = capture(source, index, refs[index])
        captured = perf_counter_ns()
        path.verify(parts)
        verified = perf_counter_ns()
        self.spans["external"][phase + "_capture"] += captured - start
        self.spans["external"][phase + "_oracle"] += verified - captured
        self.requests += 1
        self.answers.update(bytes.fromhex(refs[index][2][1]))
        self.answers.update(path.used.value.to_bytes(8, "little"))
        self.work[phase]["requests"] += 1
        self.work[phase]["cells_beyond_sentinel"] += path.used.value - 1
        self.high["cells"] = max(self.high["cells"], path.used.value)
        self.high["storage"] = max(self.high["storage"], path.offset)
        self.high["rows"] = max(self.high["rows"], path.versions[index].count)
        # Target role, first visit and checkpoint status are independent dimensions.
        for pos, j in enumerate(route):
            v = path.versions[j]
            key = v.target[:32]
            self.answers.update(v.target)
            self.high["edits"] = max(self.high["edits"], v.edits)
            labels = ("target" if j == index else "ancestor", "repeat" if key in self.seen else "unique",
                      "delta" if v.target[-1] else "checkpoint")
            self.seen.add(key)
            self.work[phase].update(rows=1, record_bytes=v.size, edits=v.edits)
            # Do not sum overlapping dimensions into the wall-time breakdown.
            for label in labels:
                group = phase + "_" + label
                self.work[group].update(rows=1, record_bytes=v.size, edits=v.edits)
                # The control records the same logical counts without native timing hooks.
                if self.traced:
                    self.spans[group].update(rows[pos])

    def report(self, stats):
        """Require complete paths and return calibration alongside raw spans."""
        require(self.requests == len(self.seen) == stats["operations"], "incomplete signed history")
        require(sum(self.buffers.values()) == stats["path_buffers"], "path capacity")
        require(self.work["first"]["rows"] + self.work["remaining"]["rows"] == stats["row_reads"],
                "different path count")
        # Exclusive components must add up exactly to the existing host timer.
        if self.traced:
            require(sum(self.spans["first"].values()) == stats["lookup_ns"], "first accounting")
            require(sum(self.spans["remaining"].values()) == stats["remaining_ns"], "remaining accounting")
        self.lib.rx_trace_start()
        self.lib.rx_trace_clock()
        require(self.lib.rx_trace_stop(self.words) == 400, "clock sample")
        times = self.words[1::2]
        intervals = [b - a for a, b in zip(times, times[1:])]
        require(min(intervals) >= 0, "clock reversal")
        stats.update(traced=self.traced, work=self.work, spans_ns=self.spans, setup_ns=self.setup,
                     high_water=self.high, capacity_bytes=self.buffers, checked_sequence=self.answers.hexdigest(),
                     adjacent_mark_ns=latency(intervals))
        return stats


def panel(lib, source, root, refs, full):
    """Match the two read implementations in forward and reverse order."""
    manifest, _, oracle, tip = fixtures(lib, source, root, refs, full)
    original = (root / "middle/db/log").stat()
    order = [(route, image) for route in ("bounded", "tip") for image in ("control", "traced")]
    results = []
    # Each worker gets the same accepted targets and one of the two immutable images.
    for route, image in order + order[::-1]:
        case = root / route
        before = verify_journal(case, original, oracle, tip)
        library = Path(lib._name).with_name(image + ".so")
        cmd = [sys.executable, "-B", __file__, source, "--worker", library, case, route]
        response = subprocess.run(cmd, input=manifest, stdout=subprocess.PIPE, check=True, text=True)
        after = verify_journal(case, original, oracle, tip)
        row = json.loads(response.stdout)
        require(row["traced"] == (image == "traced") and row["route"] == route, "worker mismatch")
        row.update(log_before=before, log_after=after)
        results.append(row)
    # The independent oracle must have verified every wire, value and root in the same order.
    for field in ("log", "operations", "first_hash", "row_reads", "path_buffers", "peak_cells",
                  "work", "high_water", "capacity_bytes", "checked_sequence"):
        require(all(r[field] == results[0][field] for r in results), ("unmatched reader", field))
    return dict(readers=results, log_blake2b256=oracle, fresh_process=True,
                page_cache="shared, full journal read before each worker")


def main():
    """Build and check separately from running the approved measurement window."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--images", type=Path)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    # Workers run only after the parent has prepared the exact fixture.
    if args.worker:
        image, root, route = args.worker
        require(route in ("bounded", "tip") and Path(image).stem in ("control", "traced"), "unknown worker")
        lib = load_library(image)
        observer = Observer(lib, Path(image).stem == "traced")
        print(json.dumps(observer.report(worker(args.source, lib, Path(root), route, observer))))
        return
    require(args.images is not None, "supply --images under build")
    images = args.images.resolve()
    require(BUILD.resolve() in images.parents, "use a dedicated build directory")
    # Keep compilation and interruption tests outside measurement windows.
    if args.prepare:
        from prefix_pair import controls
        images.mkdir(parents=True, exist_ok=True)
        (images / "checked.json").write_text("{}")
        build(images)
        # Test refused reads and publication states in both native images.
        for image in ("control", "traced"):
            with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
                controls(load_library(images / (image + ".so")), Path(tmp))
        (images / "checked.json").write_text(json.dumps(image_ids(images), sort_keys=True))
        return
    require(image_ids(images) == json.loads((images / "checked.json").read_text()), "unchecked images")
    lib = load_library(images / "control.so")
    # Preserve separate Full stores for their distinct anchors.
    if args.full:
        study(lib, args.full, True, (), panel)
    study(lib, args.source, False, (10, 32, 100, 200), panel)


# Only the explicit driver may build or launch a measurement worker.
if __name__ == "__main__":
    main()
