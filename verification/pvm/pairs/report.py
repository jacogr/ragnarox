# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Static training votes and disjoint executed edges for the unfused interpreter."""

from collections import Counter, defaultdict
from fractions import Fraction
import hashlib
import json

from . import heldout

ALL = (1 << 13) - 1
# Every member of these instruction classes completes without a guest interrupt.
CLASSES = {
    "constant": (20, 51),
    "move": (100,),
    "count": range(101, 107),
    "extend": (107, 108, 109),
    "bits": (110, 132, 133, 134, 210, 211, 212, 224, 225, 226),
    "add": (131, 141, 149, 154, 190, 191, 200, 201),
    "multiply": (135, 150, 192, 202, 213, 214, 215),
    "divide": (193, 194, 195, 196, 203, 204, 205, 206),
    "compare": (136, 137, 142, 143, 216, 217),
    "shift": (138, 139, 140, 144, 145, 146, 151, 152, 153, 155, 156, 157, 197, 198, 199, 207, 208, 209),
    "select": (147, 148, 218, 219),
    "rotate": (158, 159, 160, 161, 220, 221, 222, 223),
    "minmax": (227, 228, 229, 230),
}
GROUP = {op: name for name, ops in CLASSES.items() for op in ops}


def effects(op, a, b, d):
    """Return read and write masks in the original instruction's operand order."""
    a, b, d = 1 << a, 1 << b, 1 << d
    # A host suspension may observe and replace every register.
    if op == 10:
        return ALL, ALL
    # Literals, absolute loads and direct load-and-jump write A.
    if op in (20, 80) or 51 <= op <= 58:
        return 0, a
    # Indirect jump, absolute stores, base-relative immediates and unary branches.
    if op == 50 or 59 <= op <= 62 or 70 <= op <= 73 or 81 <= op <= 90:
        return a, 0
    # Unary operations use D as destination.
    if 100 <= op <= 110:
        return a, d
    # Register stores and two-register branches consume A and B.
    if 120 <= op <= 123 or 170 <= op <= 175:
        return a | b, 0
    # Indirect loads and ALU immediates read B. Conditional moves retain old A.
    if 124 <= op <= 161 or op == 180:
        return (a | b if op in (147, 148) else b), a
    # The corresponding three-register moves may retain the prior D.
    if 190 <= op <= 230:
        return (a | b | d if op in (218, 219) else a | b), d
    return 0, 0


def traces(path):
    """Stream checked cases without retaining all large programs at once."""
    header, rows = None, []
    with path.open() as stream:
        # Headers delimit the original decoded instructions and per-PC counters.
        for line in stream:
            # A header carries the full wire for verifying instruction locations.
            if line.startswith("case "):
                # Yield the preceding complete case before consuming the next.
                if header:
                    yield header, rows
                header, rows = line.split()[1:], []
            else:
                # Preserve decoder order for sequential edges and packing.
                rows.append(tuple(map(int, line.split())))
    # The last case has no following header.
    if header:
        yield header, rows


def inventory(header, rows):
    """Validate static boundaries and compute conservative block-local liveness."""
    name, debits, retries, wire = header
    size = rows[-1][1]
    raw = bytes.fromhex(wire)
    mask_len = (size + 7) // 8
    code = raw[-size - mask_len:-mask_len]
    mask = raw[-mask_len:]
    marked = bytearray(mask_len)
    previous = hits = 0
    boundary = True
    shape = bytearray()
    effects_list = []
    # Match the diagnostic decoder to the exact code bytes and opcode mask.
    for pc, nxt, op, a, b, d, end, count, edges in rows:
        # Reject gaps, invalid operand indices and impossible edge counts.
        if (pc != previous or nxt <= pc or code[pc] != op or not 0 <= min(a, b, d) <= max(a, b, d) <= 12 or
                end not in (0, 1) or
                not 0 <= edges <= min(count, hits) or (boundary and edges)):
            raise ValueError(f"{name}: inconsistent trace at {pc}")
        marked[pc // 8] |= 1 << (pc % 8)
        shape.extend((op, a, b, d))
        effects_list.append(effects(op, a, b, d))
        previous, hits, boundary = nxt, count, end
    # A complete invocation must contain an operation and a final static terminator.
    if marked != mask or not boundary or not sum(row[7] for row in rows):
        raise ValueError(f"{name}: incomplete census")
    live = ALL
    after = [0] * len(rows)
    # All registers remain observable at exits, faults and host interruptions.
    for i in reversed(range(len(rows))):
        read, write = effects_list[i]
        after[i] = ALL if rows[i][6] else live
        live = (after[i] & ~write) | read
        # A failed memory access or suspension can expose the whole pre-state.
        if rows[i][2] not in GROUP and rows[i][2] != 2:
            live = ALL
    meta = dict(wire=hashlib.sha256(raw).hexdigest(), code=hashlib.sha256(code + mask).hexdigest(), shape=hashlib.sha256(shape).hexdigest(),
                instructions=len(rows), operations=sum(r[7] for r in rows), debits=int(debits),
                markers=sum(r[7] for r in rows if r[2] == 2), retries=int(retries), adjacency=sum(r[8] for r in rows))
    return name, meta, effects_list, after


def analyze(header, rows, selected):
    """Count all pairs, then apply independent and joint leftmost packing."""
    name, meta, masks, live = inventory(header, rows)
    pairs, families = defaultdict(Counter), defaultdict(Counter)
    last = {}
    prior = None
    conflicts = Counter()
    # Only the first instruction's terminator flag determines static adjacency.
    for i in range(1, len(rows)):
        first, second = rows[i - 1], rows[i]
        # The terminating operation may finish a pair but cannot start one.
        if first[6]:
            prior = None
            continue
        x, y = first[2], second[2]
        r1, w1 = masks[i - 1]
        r2, w2 = masks[i]
        edge = second[8]
        key = f"{x}+{y}"
        # Selects and host replies may retain an old destination despite a possible write.
        killed = 0 if y == 10 or y in CLASSES["select"] else w2
        first_live = bool(w1 & ~killed & live[i])
        stats = pairs[key]
        stats.update(static=1, executed=edge, raw=bool(w1 & r2), war=bool(r1 & w2),
                     waw=bool(w1 & w2), alias=bool((r1 & w1) | (r2 & w2)),
                     first_live=first_live, second_live=bool(w2 & live[i]))
        # Exclude independent neighbors and any instruction capable of an interrupt.
        if x not in GROUP or y not in GROUP or not w1 & r2:
            prior = None
            continue
        family = f"{GROUP[x]}+{GROUP[y]}"
        count = families[family]
        count.update(static=1, executed=edge, waw=bool(w1 & w2), first_live=first_live)
        # A pair may compete with the previous candidate for its first slot.
        if prior:
            conflicts[f"{prior} / {family}"] += 1
            count["overlap_left"] += 1
            families[prior]["overlap_right"] += 1
        prior = family
        # Rank a family in isolation, then simulate the frozen union separately.
        for rule in ([family, "joint"] if family in selected else [family]):
            # Claim both slots unless the previous chosen pair owns the first.
            if last.get(rule) != i - 1:
                last[rule] = i
                families[rule].update(packed=1, saved=edge)
    return name, dict(meta, pairs=pairs, families=families, conflicts=conflicts)


def rank(cases):
    """One vote per origin, independent of executions, sizes and repeated shapes."""
    origins = defaultdict(dict)
    seen = set()
    # Repeated input data and entry points cannot increase the code's weight.
    for case in cases.values():
        # Identical code and masks contribute only their first occurrence.
        if case["code"] not in seen:
            seen.add(case["code"])
            origins[case["origin"]].setdefault(case["shape"], case)
    names = {f for case in cases.values() for f in case["families"]} - {"joint"}
    scores = {}
    # Use exact fractions until the final presentation.
    for f in names:
        shares = []
        # Split an origin’s weight equally among its distinct templates.
        for templates in origins.values():
            values = [Fraction(c["families"].get(f, {}).get("packed", 0), c["instructions"])
                      for c in templates.values()]
            shares.append(sum(values) / len(values))
        scores[f] = (sum(v > 0 for v in shares), sum(shares) / len(shares))
    ordered = sorted(scores, key=lambda f: (-scores[f][0], -scores[f][1], f))
    return [dict(family=f, breadth=scores[f][0], coverage=float(scores[f][1])) for f in ordered]


def summary(data):
    """Keep dynamic estimates separate from the static selection table."""
    lines = ["# Unfused instruction census", "", f"Revision `{data['revision']}`.",
             "Frozen families are " + ", ".join(data["selected"]) + ".", ""]
    # Held-out results never reorder the training list.
    if "ranking" in data:
        lines.extend(["| Family | Origins | Mean static coverage |", "|---|---:|---:|"])
        # Include single-origin families so exclusions are auditable.
        for row in data["ranking"]:
            lines.append(f"| {row['family']} | {row['breadth']} | {row['coverage']:.5%} |")
    lines.extend(["", "| Case | Static ops | Operations | Markers | Debits | Retries | Adjacent | Packed | Saved |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|"])
    # Each row describes exactly one fresh call, including zero coverage.
    for name, case in data["cases"].items():
        joint = case["families"].get("joint", {})
        lines.append(f"| {name} | {case['instructions']} | {case['operations']} | {case['markers']} | "
                     f"{case['debits']} | {case['retries']} | {case['adjacency']} | "
                     f"{joint.get('packed', 0)} | {joint.get('saved', 0)} |")
    return "\n".join(lines) + "\n"


def publish(out, expected, revision, frozen=None):
    """Rank training code once and replay the exact packing over checked traces."""
    inputs = ["guests"] if frozen else ["perf", "guests"]

    def collect(selected):
        """Keep loop counts, entry points and validation programs out of voting."""
        cases = {}
        # Require a full unique set of cases on both passes.
        for source in inputs:
            # A new trace begins only after the driver checks the prior case.
            for header, rows in traces(out / f"{source}.txt"):
                name, case = analyze(header, rows, selected)
                # Never allow a repeated name to overwrite the previous trace.
                if name in cases:
                    raise ValueError(f"duplicate {name}")
                case["origin"] = "synthetic" if source == "perf" else name.split("-")[0]
                cases[name] = case
        # Do not publish partial or unexpected suites.
        if sorted(cases) != sorted(expected):
            raise ValueError("unexpected census membership")
        return cases

    data = dict(revision=revision, polkavm=heldout.REVISION,
                traces={s: hashlib.sha256((out / f"{s}.txt").read_bytes()).hexdigest() for s in inputs})
    # Holdouts use the published selection without a call to rank.
    if frozen:
        data["selected"] = frozen["selected"]
        data["corpus"] = heldout.DIGEST
    else:
        # Only the training corpus determines eligibility and order.
        ranking = rank(collect([]))
        data["ranking"] = ranking
        data["selected"] = [r["family"] for r in ranking if r["breadth"] >= 2][:3]
    data["cases"] = collect(data["selected"])
    (out / "census.json").write_text(json.dumps(data, indent=2) + "\n")
    (out / "summary.md").write_text(summary(data))
