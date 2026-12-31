# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check Tiny transition facts against the original reports and posterior chapters."""

from hashlib import blake2b
from assurancecases import credential, fixed, natural, octets
from statisticstrace import key


def observe(reports, wire, guarantees):
    """Locate each original report by its package prefix and signed credential suffix."""
    # Bind package and credentials within the same original signed block.
    for item in guarantees:
        spec = item["report"]["package_spec"]
        package = octets(spec["hash"], 32)
        prefix = package + fixed(spec["length"]) + octets(spec["erasure_root"], 32)
        credentials = item["signatures"]
        suffix = fixed(item["slot"]) + natural(len(credentials)) + b"".join(map(credential, credentials))
        # Repeated anchors could select the wrong bytes.
        if wire.count(prefix) != 1 or wire.count(suffix) != 1:
            raise ValueError("ambiguous report extent")
        start, end = wire.index(prefix), wire.index(suffix)
        # Credential data must follow a nonempty report body.
        if end <= start + len(prefix):
            raise ValueError("empty report")
        # Each package in a pinned trace has exactly one observed report.
        if package in reports:
            raise ValueError("ambiguous package history")
        reports[package] = blake2b(wire[start:end], digest_size=32).digest()


def verify_facts(engine, reports, slot):
    """Compare the verified slot and executed reports with separate wire identities."""
    contest = engine.state[key(4)]
    # Tiny has six validators with a single-byte count and a 144-byte ring commitment.
    if len(contest) < 1 + 6 * 336 + 145 or contest[0] != 6:
        raise ValueError("unexpected Tiny schedule")
    n = contest[0]
    offset = 1 + n * 336 + 144
    width = 32 if contest[offset] else 33
    start = offset + 1 + width * (slot % 12)
    # Check the schedule after rotation using only the verified state bytes.
    if engine.sealer != contest[start:start + width]:
        raise ValueError("posterior sealer mismatch")
    history = engine.state[key(15)]
    # Chapter 15 contains one package set per Tiny epoch slot, newest last.
    for _ in range(12):
        # A missing count cannot represent an empty slot.
        if not history:
            raise ValueError("missing Tiny history count")
        count = history[0]
        # Each count in the pinned Tiny traces fits one natural byte.
        if count >= 128 or len(history) < 1 + 32 * count:
            raise ValueError("unexpected Tiny package set")
        packages, history = history[1:1 + 32 * count], history[1 + 32 * count:]
    expected = [reports[packages[i:i + 32]] for i in range(0, len(packages), 32)]
    actual = [engine.accumulated[i:i + 32] for i in range(0, len(engine.accumulated), 32)]
    # Package sets lose execution order. Compare all report identities and multiplicities.
    if history or sorted(expected) != sorted(actual):
        raise ValueError("executed report mismatch")
