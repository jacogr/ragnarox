# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Expand the production message schedule into two disposable trial modules."""

import hashlib
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
BASE = "ee4d740f8dd33614e36ed33981dda7508073cb54c7cfe3cc8b578a32230d6680"


def scalar(number, row):
    """Expand columns then diagonals in the same order as the scalar loop."""
    yield f"\t; Round {number}"
    # A always runs in ascending order, with rows B, C and D shifted on the diagonal.
    for pair in range(8):
        diagonal, lane = divmod(pair, 4)
        indices = [4 * r + (lane + diagonal * r) % 4 for r in range(4)]
        args = [f"~v[{i}]" for i in indices] + [f"~m[{i}]" for i in row[2 * pair:2 * pair + 2]]
        yield "\t@blake2b.mix(" + ", ".join(args) + ")"


def vector(number, row):
    """Keep row B stationary, with diagonal G lanes in order 3, 0, 1, 2."""
    yield f"\n\t; Round {number}, sigma row {number % 10}. Align diagonals on B, then restore columns."
    # The second set of pairs starts at index four in the schedule.
    for half, pairs in enumerate(((0, 1, 2, 3), (7, 4, 5, 6))):
        name = f"%p{number}_{half}"
        # Pack the first and second message operands separately.
        for j in (0, 1):
            words = ", ".join(f"~m[{row[2 * pair + j]}]" for pair in pairs)
            yield f"\t{name}_{j} = @blake2b.pack({words})"
        yield f"\t@blake2b.mix(~a, ~b, ~c, ~d, {name}_0, {name}_1)"
        # Invert the shifts after the diagonal mix.
        for reg, shift in (("a", -1), ("c", 1), ("d", 2)):
            delta = shift if half == 0 else -shift
            mask = ", ".join(f"i32 {(i + delta) % 4}" for i in range(4))
            yield f"\t~{reg} = shufflevector <4 x i64> ~{reg}, <4 x i64> poison, <4 x i32> <{mask}>"


def variants(source):
    """Refuse source drift before slicing the scalar implementation at fixed anchors."""
    # The trial measures one specific baseline and should disappear after the decision.
    if hashlib.sha256(source.encode()).hexdigest() != BASE:
        raise ValueError("BLAKE2b baseline changed, retire or revisit the trial")
    rows = [bytes.fromhex(s.replace("\\", "")) for s in re.findall(r'c"([^"]+)"', source)]
    schedule = list(enumerate(rows + rows[:2]))
    rounds = "\n".join(line for n, row in schedule for line in scalar(n, row))
    fixed = (source[:source.index("; Each row")] + source[source.index("; G mixes"):source.index("\t~round:")]
             + rounds + "\n" + source[source.index("\t~i = 0\n\t; Fold"):])
    template = (HERE / "vector.xlls.in").read_text()
    rounds = "\n".join(line for n, row in schedule for line in vector(n, row))
    lanes = template.replace("\n; INSERT ROUNDS", rounds) + "\n" + source[source.index("; Borrow the message"):]
    # Force compression into both candidates while preserving the original baseline.
    return {arm: text.replace("i1 %last) {", "i1 %last) alwaysinline {")
            for arm, text in (("fixed", fixed), ("lanes", lanes))}


def bridge(root, work):
    """Import the production module unchanged and namespace the two alternatives."""
    source = (root / "lib/hash/blake2b.xlls").read_text()
    wrapper = (HERE.parent / "bridge.xlls").read_text()
    header, body = wrapper.split("; Borrow one message")
    body = "; Borrow one message" + body
    wrappers = [body]
    digests = {"current": BASE}
    # All three wrappers come from one source and share a single copy of each library import.
    for arm, text in variants(source).items():
        digests[arm] = hashlib.sha256(text.encode()).hexdigest()
        # Keep a canonical module for standalone text-size measurement.
        (work / arm).mkdir()
        (work / arm / "blake2b.xlls").write_text(text)
        entry = f"@{arm}.256"
        (work / f"{arm}.xlls").write_text(text.replace("@blake2b.", f"@{arm}."))
        header += f'&import "{arm}.xlls" {{ {entry} }}\n'
        wrappers.append(body.replace("@rx_blake2b", f"@rx_{arm}").replace("@blake2b.256", entry))
    (work / "bridge.xlls").write_text(header + "\n" + "\n".join(wrappers))
    return digests
