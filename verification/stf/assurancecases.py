#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify isolated assurances with actual signatures and original input bytes."""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile

from statisticstrace import Span, traces, verify

HERE = Path(__file__).resolve().parent
natural, octets = traces.natural, verify.octets
PINS = {
    "tiny": "bfeb3a9af1865b2a72d8e625caf6296d3eb197cc543e565aada20e9107dc3e70",
    "full": "d4787b981248ce3cf8db14c6e9a28b3ffbfa0ada978f7fa69d854449d62f5862",
}
ERRORS = ("bad_validator_index", "core_not_engaged", "bad_signature", "not_sorted_or_unique_assurers")


def fixtures(root, profile):
    """Bind the profile-specific set of original JSON and binary pairs."""
    base = root / "stf/assurances" / profile
    files = {path.relative_to(root).as_posix(): path.read_bytes()
             for ext in ("json", "bin") for path in base.glob("*." + ext)}
    lines = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Reject missing, additional or altered files before parsing either format.
    if hashlib.sha256(lines.encode()).hexdigest() != PINS[profile]:
        raise ValueError(f"{base}: expected original cases at {verify.REVISION}")
    # Reuse the authenticated bytes for both members of each pair.
    for name in sorted(n[:-4] for n in files if n.endswith(".bin")):
        yield name, files[name + ".bin"], json.loads(files[name + ".json"])


def fixed(value, size=4):
    """Fixture integers have explicit little-endian widths."""
    return value.to_bytes(size, "little")


def blob(value):
    """Encode the actual octet length before a variable payload."""
    raw = octets(value)
    return natural(len(raw)) + raw


def report(item):
    """Independently frame the report subset found in these pinned examples."""
    spec, ctx = item["package_spec"], item["context"]
    data = bytearray(octets(spec["hash"], 32) + fixed(spec["length"]) + octets(spec["erasure_root"], 32)
                     + fixed(spec["erasure_shards"], 2) + octets(spec["exports_root"], 32)
                     + fixed(spec["exports_count"], 2))
    data.extend(octets(ctx["anchor"], 32) + fixed(ctx["anchor_slot"]) + octets(ctx["state_root"], 32)
                + octets(ctx["beefy_root"], 32) + octets(ctx["lookup_anchor"], 32)
                + fixed(ctx["lookup_anchor_slot"]) + octets(ctx["lookup_anchor_state_root"], 32))
    # Include prerequisites before the core and root pairs after the trace.
    data.extend(natural(len(ctx["prerequisites"])) + b"".join(octets(h, 32) for h in ctx["prerequisites"]))
    data.extend(natural(item["core_index"]) + octets(item["authorizer_hash"], 32)
                + natural(item["auth_gas_used"]) + blob(item["auth_output"]))
    data.extend(natural(len(item["segment_root_lookup"])))
    # Preserve the original order, including invalid dictionaries.
    for pair in item["segment_root_lookup"]:
        data.extend(octets(pair["work_package_hash"], 32) + octets(pair["segment_tree_root"], 32))
    data.extend(natural(len(item["results"])))
    # These reports contain successful refinement results only.
    for digest in item["results"]:
        data.extend(fixed(digest["service_id"]) + octets(digest["code_hash"], 32)
                    + octets(digest["payload_hash"], 32) + fixed(digest["accumulate_gas"], 8))
        data.extend(b"\0" + blob(digest["result"]["ok"]))
        data.extend(b"".join(natural(digest["refine_load"][k]) for k in
                             ("gas_used", "imports", "extrinsic_count", "extrinsic_size", "exports")))
    return bytes(data)


def credential(item):
    """Encode an index and the exact signature, preserving invalid order."""
    return fixed(item["validator_index"], 2) + octets(item["signature"], 64)


def assignment(item):
    """Retain the guarantee slot and the distinct assignment timestamp."""
    # Each idle position still has an option tag.
    if item is None:
        return b"\0"
    g = item["guarantee"]
    return (b"\x01" + report(g["report"]) + fixed(g["slot"]) + natural(len(g["signatures"]))
            + b"".join(credential(s) for s in g["signatures"]) + fixed(item["registered_slot"]))


def validators(keys):
    """The posterior set in one isolated example lies outside Safrole bounds."""
    fields = (("bandersnatch", 32), ("ed25519", 32), ("bls", 144), ("metadata", 128))
    return natural(len(keys)) + b"".join(octets(k[name], width) for k in keys for name, width in fields)


def spans(raw, source, full):
    """Require exact JSON framing before splitting original input and target bytes."""
    fields, pre, result, post = (source[k] for k in ("input", "pre_state", "output", "post_state"))
    xt = natural(len(fields["assurances"])) + b"".join(
        octets(a["bitfield"], 43 if full else 1) + credential(a) for a in fields["assurances"])
    header = fixed(fields["slot"]) + octets(fields["parent"], 32)
    prior = b"".join(map(assignment, pre["avail_assignments"]))
    active, posterior = (validators(pre[k]) for k in ("curr_validators", "post_validators"))
    # Neither validator sequence changes as part of this isolated step.
    if any(pre[k] != post[k] for k in ("curr_validators", "post_validators")):
        raise ValueError("validator context changed")
    # Keep successful reports ordered and failures distinct.
    if "ok" in result:
        reports = result["ok"]["reported"]
        output = b"\0" + natural(len(reports)) + b"".join(map(report, reports))
    # Failure leaves every prior assignment in place.
    else:
        output = bytes((1, ERRORS.index(result["err"])))
        # Require a byte-preserving rejection independently of the transition.
        if pre != post:
            raise ValueError("rejection changed state")
    expected = output + b"".join(map(assignment, post["avail_assignments"]))
    inputs = (xt, header, prior, active, posterior)
    # The target lies after the prior context and before the repeated keys.
    if raw != b"".join(inputs) + expected + active + posterior:
        raise ValueError("fixture framing mismatch")
    offset = 0
    values = []
    # Pass only input spans through the native interface.
    for field in inputs:
        values.append(raw[offset:offset+len(field)])
        offset += len(field)
    return values, raw[offset:offset+len(expected)]


def native(out, *, level="-O3"):
    """Compile the real admission path, exposing descriptor sizes for the caller."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs",
               "-I", "rx-crypto=lib/crypto"]
    lib = verify.build_library(out, HERE / "assurancecases.xlls", imports, level=level)
    lib.rx_assignment_size.restype = lib.rx_report_size.restype = c.c_uint64
    lib.rx_assurances.argtypes = [c.c_bool, c.POINTER(Span)] + [c.c_void_p] * 4 + [c.c_uint64]
    lib.rx_assurances.restype = c.c_int64
    return lib


def transition(lib, full, values, capacity=None):
    """Separate decoding and staging failures from unchanged protocol rejection."""
    cores = 341 if full else 2
    src = (Span * 5)(*(Span(v, len(v)) for v in values))
    # Each core can contribute at most one assignment or one available report.
    sizes = [cores * fn() for fn in (lib.rx_assignment_size, lib.rx_report_size)]
    destinations = [(c.c_uint64 * ((n + 7) // 8))() for n in sizes]
    # Sentinel bytes are never read as typed values by the transition.
    for dest in destinations:
        c.memset(dest, 0xA5, c.sizeof(dest))
    # Prior assignment encoding bounds every successful projection plus framing.
    cap = len(values[2]) + 16 if capacity is None else capacity
    out, scratch = c.create_string_buffer(cap), c.create_string_buffer(cap)
    size = lib.rx_assurances(full, src, *destinations, out, scratch, cap)
    # A malformed span or short staging buffer cannot count as a rejection.
    if not 0 <= size <= cap:
        raise ValueError("fixture decode or staging failed")
    # Check every byte of both result arrays, including unused suffixes.
    if not size:
        # Even a late signature failure must leave all outputs untouched.
        if any(bytes(d) != b"\xa5" * c.sizeof(d) for d in destinations) or any(out.raw):
            raise ValueError("rejection changed destinations")
        return None
    return out.raw[:size]


def main():
    """Compare acceptance and exact successful bytes without supplying outcomes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        lib = native(Path(tmp), level="-O" + args.level)
        # Authenticate the two sets independently.
        for profile in PINS:
            full = profile == "full"
            accepted = rejected = reports = signatures = 0
            # Preserve the original ordering and malformed indices through admission.
            for name, raw, source in fixtures(args.root, profile):
                values, expected = spans(raw, source, full)
                result = transition(lib, full, values)
                # Compare the complete ordered report sequence and assignment state.
                if expected[0] == 0:
                    # Reject any mismatch including an unexpected admission failure.
                    if result != expected:
                        raise ValueError(f"{name}: result or assignments differ")
                    accepted += 1
                    reports += len(source["output"]["ok"]["reported"])
                    signatures += len(source["input"]["assurances"])
                # Error names are fixture metadata, separate from the optional result.
                elif result is None:
                    rejected += 1
                # A successful transition cannot satisfy a negative example.
                else:
                    raise ValueError(f"{name}: unexpected acceptance")
            print(f"{profile}: {accepted} accepted, {rejected} rejected unchanged, "
                  f"{reports} available, {signatures} signatures on accepted inputs")


# Permit focused native and framing checks without a complete fixture run.
if __name__ == "__main__":
    main()
