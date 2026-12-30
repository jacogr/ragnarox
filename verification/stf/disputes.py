#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check both isolated Disputes profiles against authenticated binary and JSON pairs."""

import argparse
from collections import Counter
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile

from preimages_cases import natural, u32, variable, verify

HERE = Path(__file__).resolve().parent
PINS = {
    "tiny": (40, 2, "14a65e1dcf57c60c82a2a2ea56064641ccdc37fbfcd531df1745368832069074"),
    "full": (42, 341, "e1b136a760b2bb1a7181f657430591d45aad9b71be7031864375b518a54606db"),
}
ERRORS = ("already_judged", "bad_vote_split", "verdicts_not_sorted_unique", "judgements_not_sorted_unique",
          "culprits_not_sorted_unique", "faults_not_sorted_unique", "not_enough_faults", "culprits_verdict_not_bad",
          "fault_verdict_wrong", "offender_already_reported", "bad_judgement_age", "bad_validator_index",
          "bad_signature", "bad_guarantor_key", "bad_auditor_key", "bad_votes_count")


def fixtures(root, profile):
    """Pin each profile independently, including names and the complete pair inventory."""
    count, _, pin = PINS[profile]
    folder = root / "stf" / "disputes" / profile
    files = {f.relative_to(root).as_posix(): f.read_bytes() for f in folder.iterdir() if f.suffix in (".bin", ".json")}
    manifest = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Refuse a missing or modified pair before decoding the JSON.
    if len(files) != 2 * count or hashlib.sha256(manifest.encode()).hexdigest() != pin:
        raise ValueError(f"{profile} requires unchanged pairs at {verify.REVISION}")
    # Reuse the authenticated bytes without reopening files.
    for name in sorted(n for n in files if n.endswith(".bin")):
        yield name, files[name], json.loads(files[name[:-4] + ".json"])


def h(value):
    """Hash and Ed25519 public key fields both occupy 32 bytes."""
    return verify.octets(value, 32)


def seq(items, encode):
    """Preserve list order and any duplicates in negative examples."""
    return natural(len(items)) + b"".join(encode(item) for item in items)


def votes(v):
    """Encode a verdict with the fixture's actual vote count."""
    return h(v["target"]) + u32(v["age"]) + seq(v["votes"], lambda j:
        bytes([j["vote"]]) + j["index"].to_bytes(2, "little") + verify.octets(j["signature"], 64))


def offense(item):
    """Only faults carry a vote byte."""
    flag = bytes([item["vote"]]) if "vote" in item else b""
    return h(item["target"]) + flag + h(item["key"]) + verify.octets(item["signature"], 64)


def validator(item):
    """Rebuild the complete validator row including the unused fields."""
    return (h(item["bandersnatch"]) + h(item["ed25519"]) +
            verify.octets(item["bls"], 144) + verify.octets(item["metadata"], 128))


def placeholder(item, index):
    """Recognize only the dummy reports in progress_invalidates_avail_assignments-1."""
    # The other 80 inputs contain only unoccupied cores.
    if item is None:
        return b"\x00"
    g = item["guarantee"]
    r = g["report"]
    z = "0x" + "00" * 32
    spec = r["package_spec"]
    ctx = dict(anchor=z, anchor_slot=0, state_root=z, beefy_root=z, lookup_anchor=z,
               lookup_anchor_slot=0, lookup_anchor_state_root=z, prerequisites=[])
    package = dict(hash=spec["hash"], length=0, erasure_root=z, erasure_shards=0, exports_root=z, exports_count=0)
    load = dict(gas_used=0, imports=0, extrinsic_count=0, extrinsic_size=0, exports=0)
    digest = dict(service_id=index, code_hash=z, payload_hash=z, accumulate_gas=42,
                  result={"ok": "0x010203"}, refine_load=load)
    report = dict(package_spec=package, context=ctx, core_index=index, authorizer_hash=z, auth_gas_used=0,
                  auth_output="0x030201", segment_root_lookup=[], results=[digest])
    # Never substitute a valid shard count or fabricate guarantee credentials.
    if item != dict(guarantee=dict(report=report, slot=0, signatures=[]), registered_slot=42):
        raise ValueError("unexpected assignment placeholder")
    raw = (h(spec["hash"]) + bytes(241) + natural(index) + bytes(33) + variable(b"\x03\x02\x01") +
           b"\x00\x01" + u32(index) + bytes(64) + (42).to_bytes(8, "little") +
           b"\x00" + variable(b"\x01\x02\x03") + bytes(5))
    return b"\x01" + raw + u32(0) + natural(0) + u32(42)


def chapters(state, cores):
    """Recover C(5), C(10) and the immutable prior slot and validator inputs."""
    sets = b"".join(seq(state["psi"][key], h) for key in ("good", "bad", "wonky", "offenders"))
    # The core position is the index in the fixed-size options array.
    if len(state["rho"]) != cores:
        raise ValueError("wrong number of cores")
    rho = b"".join(placeholder(item, i) for i, item in enumerate(state["rho"]))
    judges = u32(state["tau"]) + seq(state["kappa"], validator) + seq(state["lambda"], validator)
    return sets, rho, judges


def frame(raw, source, cores):
    """Reconcile every binary byte, then pass only original input spans to native code."""
    d = source["input"]["disputes"]
    xt = seq(d["verdicts"], votes) + seq(d["culprits"], offense) + seq(d["faults"], offense)
    before, rho, judges = chapters(source["pre_state"], cores)
    after, updated, same = chapters(source["post_state"], cores)
    outcome = source["output"]
    code = outcome.get("err")
    # Error codes are fixture labels, independent of production rejection order.
    if code is not None:
        result = bytes([1, ERRORS.index(code)])
        expected = None
        # A negative example has no state transition.
        if (before, rho) != (after, updated):
            raise ValueError("rejected fixture changed state")
    # Successful cases require the actual marker in wire order.
    else:
        marker = seq(outcome["ok"]["offenders_mark"], h)
        result = b"\x00" + marker
        expected = marker + after + updated
    prefix = xt + before + rho + judges
    # Slot and validators never change during isolated disputes.
    if same != judges or raw != prefix + result + after + updated + same:
        raise ValueError("fixture framing mismatch")
    offset = len(xt) + len(before)
    return (raw[:len(xt)], raw[len(xt):offset], raw[offset:offset + len(rho)],
            raw[offset + len(rho):len(prefix)]), code, expected


class View(c.Structure):
    """Match the native byte slice including embedded zeroes."""

    _fields_ = [("data", c.c_char_p), ("length", c.c_uint64)]


def run(fn, profile, parts):
    """Use a separate sentinel destination to check atomic rejection."""
    inputs = (View * 4)(*(View(v, len(v)) for v in parts))
    cap = 1 << 20
    work = c.create_string_buffer(3 * cap)
    sentinel = b"\xa5" * cap
    out = c.create_string_buffer(sentinel, cap)
    n = fn(profile == "full", inputs, out, work, cap)
    # A bridge failure cannot satisfy an expected protocol rejection.
    if n < -2 or n == 0 or n > cap:
        raise ValueError(f"invalid harness status {n}")
    # Check every byte after the result, including the entire buffer on rejection.
    if out.raw[max(n, 0):] != sentinel[max(n, 0):]:
        raise ValueError("destination changed beyond committed bytes")
    return n, out.raw[:n] if n > 0 else None


def bind(lib):
    """Use four borrowed source spans for the duration of one call."""
    fn = lib.rx_disputes
    fn.argtypes = [c.c_bool, c.POINTER(View), c.c_void_p, c.c_void_p, c.c_uint64]
    fn.restype = c.c_int64
    return fn


def isolated(fn, root, profile):
    """Require the exact output and post-state or an unchanged destination."""
    counts = Counter()
    _, cores, _ = PINS[profile]
    # Exercise every authenticated binary including each profile-specific case.
    for name, raw, source in fixtures(root, profile):
        parts, code, expected = frame(raw, source, cores)
        occupied = len(parts[2]) != cores
        # The placeholder path must never absorb an unrelated case.
        if occupied != name.endswith("/progress_invalidates_avail_assignments-1.bin"):
            raise ValueError(f"{name} unexpected assignment inventory")
        status, result = run(fn, profile, parts)
        # Rejection during decoding is only expected for impossible vote counts.
        if result != expected or (status == -2 and code != "bad_votes_count"):
            raise ValueError(f"{name} expected {code or 'success'}, got {status}")
        counts[code or "success"] += 1
        counts["placeholders"] += occupied
    return counts


def main():
    """Run on a local pinned checkout after building the repository toolchain."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as directory:
        # Keep distinct output directories so the loader cannot reuse an earlier image.
        for level in ("-O0", "-O3"):
            out = Path(directory) / level
            out.mkdir()
            imports = ["-I", "rx-crypto=lib/crypto", "-I", "rx-stf=stf", "-I", "rx-types=types",
                       "-I", "rx-codecs=codecs"]
            fn = bind(verify.build_library(out, HERE / "disputescases.xlls", imports, level=level))
            # The two inventories have distinct names, counts and pins.
            for profile in PINS:
                counts = isolated(fn, args.root, profile)
                print(level, profile, json.dumps(counts, sort_keys=True))


# Unit tests import the framing helpers without running the native sweep.
if __name__ == "__main__":
    main()
