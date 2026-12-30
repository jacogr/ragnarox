#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare C(5), C(10) and observable C(13) fields before a separate mixed-state root check."""

import argparse
from collections import Counter
import ctypes as c
from pathlib import Path
import tempfile

import replay
from replay import key, sweep, traces, verify

HERE = Path(__file__).resolve().parent


class Span(c.Structure):
    """Match the borrowed data pointer and explicit octet count of %Bytes."""
    _fields_ = [("data", c.c_char_p), ("length", c.c_uint64)]


def native(out, *, level="-O3"):
    """Bind the tiny statistics bridge with nine independent input spans."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs",
               "-I", "rx-crypto=lib/crypto"]
    lib = verify.build_library(out, HERE / "statisticstrace.xlls", imports, level=level)
    lib.rx_trace_stats.argtypes = [c.POINTER(Span)] + [c.c_void_p] * 4 + [c.c_uint64, c.POINTER(c.c_uint64)]
    lib.rx_trace_stats.restype = c.c_uint64
    return lib


def transition(lib, block, prior, active, archived):
    """Supply only posterior validator context alongside prior state and block."""
    values = (block, prior[key(13)], prior[key(10)], prior[key(11)], prior[key(8)],
              active, archived, prior[key(5)], prior[key(9)])
    src = (Span * 9)(*(Span(v, len(v)) for v in values))
    # Keep the three encoded outputs disjoint from scratch during native use.
    cap = 1 << 20
    out, tmp, sets, rows = (c.create_string_buffer(cap) for _ in range(4))
    words = (c.c_uint64 * 14)()
    size = lib.rx_trace_stats(src, out, tmp, sets, rows, cap, words)
    mask, nsets, nrows = words[11:]
    # A failed decode or transition publishes no usable chapters.
    if not all(0 < n <= cap for n in (size, nsets, nrows)):
        raise ValueError("invalid input or failed signed transition")
    names = ("archived_signers", "signers", "available", "submissions", "epochs",
             "assurance_signatures", "verdicts", "judgment_signatures", "culprit_signatures",
             "fault_signatures", "incoming_guarantees")
    return out[:size], sets[:nsets], rows[:nrows], mask, Counter(dict(zip(names, words[:11])))


def split(raw):
    """Independently locate canonical validator, core and service spans."""
    pos = 0

    def read():
        """Decode one Appendix C natural and reject nonminimal widths."""
        nonlocal pos
        # The first octet determines the number of following low bytes.
        if pos >= len(raw):
            raise ValueError("missing counter")
        head = raw[pos]
        width = 8 - (255 - head).bit_length()
        end = pos + 1 + width
        high = head - (256 - (256 >> width))
        value = (high << (8 * width)) + int.from_bytes(raw[pos+1:end], "little")
        # A partial final natural must fail even when all missing bytes are zero.
        if raw[pos:end] != traces.natural(value):
            raise ValueError("invalid natural")
        pos = end
        return value

    # Both tiny epoch sequences require six validators, including after rotation.
    for _ in range(2):
        count = read()
        # Avoid a count outside the profile before walking the records.
        if count != 6:
            raise ValueError("invalid tiny validator count")
        # Every validator has six natural counters.
        for _ in range(count * 6):
            read()
    # Two fixed core rows follow, each containing eight counters.
    popularity = []
    # Popularity is the second natural in each row.
    for _ in range(2):
        fields = [read() for _ in range(8)]
        popularity.append(fields[1])
    prefix = raw[:pos]
    services = {}
    last = -1
    # Keep the first eight counters distinct from the final three.
    for _ in range(read()):
        service = int.from_bytes(raw[pos:pos+4], "little")
        pos += 4
        # Strict unsigned ordering also rejects duplicates.
        if service <= last:
            raise ValueError("unordered service identifiers")
        last = service
        start = pos
        # Retain exact wire spans for each comparison.
        for _ in range(8):
            read()
        middle = pos
        # Opaque accumulation statistics still require canonical framing.
        for _ in range(3):
            read()
        services[service] = raw[start:middle], raw[middle:pos]
    # Require complete consumption of the chapter.
    if pos != len(raw):
        raise ValueError("trailing activity data")
    return prefix, services, popularity


def compare(result, target, mask=0):
    """Check all observable counters before carrying any unsupported bytes."""
    prefix, rows, _ = split(result)
    expected, supplied, popularity = split(target)
    # Tiny prior C(8) always contains six keys. Compare the returned core
    # identities with an independent strict threshold on supplied counters.
    if mask != sum(1 << i for i, count in enumerate(popularity) if count > 4):
        raise ValueError("availability disagrees with supplied popularity")
    # Compare both validator sequences and all core rows byte for byte.
    if prefix != expected:
        raise ValueError("validator or core mismatch")
    # Each computed service must exist, even if its activity contributes zero gas.
    for service, (fields, omitted) in rows.items():
        # The native projection must have no supplied accumulation input.
        if omitted != bytes(3):
            raise ValueError("unexpected computed accumulation")
        # A missing computed key cannot be explained by accumulation.
        if service not in supplied or fields != supplied[service][0]:
            raise ValueError(f"missing or divergent service {service}")
    extras = supplied.keys() - rows.keys()
    # Only services with no observable activity can be absent from the projection.
    for service in extras:
        # Even one observed provision or refinement requires a computed key.
        if supplied[service][0] != bytes(8):
            raise ValueError(f"unexpected active service {service}")
    mixed = bytearray(prefix + traces.natural(len(supplied)))
    # Carry only the supplied accumulation suffix and unsupported key membership.
    for service, (_, suffix) in supplied.items():
        mixed.extend(service.to_bytes(4, "little"))
        mixed.extend(rows[service][0] if service in rows else bytes(8))
        mixed.extend(suffix)
    return bytes(mixed), Counter(computed_keys=len(rows), unsupported_keys=len(extras),
                                 unsupported_fields=3 * len(supplied), missing_accumulation_inputs=1)


def step(libs, path, block, prior, post, root):
    """Rebuild the mixed map only after the independent field comparisons."""
    stats, trie = libs
    result, sets, rows, mask, counts = transition(stats, block, prior, post[key(8)], post[key(9)])
    # Compare judgment state independently of the later assignment overlay.
    if sets != post[key(5)]:
        raise ValueError("judgment mismatch")
    # C(10) already includes this block's newly guaranteed reports.
    if rows != post[key(10)]:
        raise ValueError("assignment mismatch")
    chapter, coverage = compare(result, post[key(13)], mask)
    mixed = post.copy()
    mixed[key(5)], mixed[key(10)], mixed[key(13)] = sets, rows, chapter
    verify.rebuild(trie, path, (mixed, root), verbose=False)
    counts.update(coverage)
    counts.update(blocks=1, judgments=1, assignments=1, mixed_roots=1)
    return counts


def main():
    """Require every numbered tiny step and label mixed roots separately."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    # Do not silently use a different binary revision or family list.
    if traces.BINARY.keys() != sweep.FAMILIES.keys() or traces.examples.REVISION != verify.REVISION:
        raise ValueError("inconsistent trace manifests")
    totals = Counter()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        out = Path(tmp)
        trie = out / "trie"
        trie.mkdir()
        libs = native(out, level="-O" + args.level), verify.compile_bridge(trie)
        # Reuse the authenticated raw block framing and continuity checks.
        for family in sweep.FAMILIES:
            counts = replay.family_counts(libs, args.root, family, transition=step)
            print(f"{family}: {dict(counts)}")
            totals.update(counts)
    expected = sum(n for n, _ in sweep.FAMILIES.values())
    # Never report success with missing blocks or skipped root checks.
    if totals["blocks"] != expected or totals["mixed_roots"] != expected:
        raise ValueError(f"incomplete statistics replay: {dict(totals)}")
    print(f"{verify.REVISION}: {dict(totals)}, skipped=0")


# Allow focused tests to use the independent comparison without compilation.
if __name__ == "__main__":
    main()
