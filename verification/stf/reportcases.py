#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check isolated Reports admission and the projected state changes."""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile

from assurancecases import Span, credential, fixed, natural, octets, validators, verify, report

HERE = Path(__file__).resolve().parent
PINS = {
    "tiny": "1d863c492b0c2d63a2d6686094150dd0ea45a9b82eb438cd5d7f16c3d396e512",
    "full": "d8205d8cb56c24878eebb6a76e31a4a3332bf62097e0d26f9c35f6123bb00442",
}
ERRORS = """bad_core_index future_report_slot report_epoch_before_last insufficient_guarantees
out_of_order_guarantee not_sorted_or_unique_guarantors wrong_assignment core_engaged anchor_not_recent
bad_service_id bad_code_hash dependency_missing duplicate_package bad_state_root bad_beefy_mmr_root
core_unauthorized bad_validator_index work_report_gas_too_high service_item_gas_too_low too_many_dependencies
segment_root_lookup_invalid bad_signature work_report_too_big banned_validator lookup_anchor_not_recent
missing_work_results bad_anchor_slot bad_erasure_shards refine_load_too_high bad_exports_count
bundle_too_big auth_gas_too_high""".split()


def fixtures(root, profile):
    """Authenticate both representations of each case before splitting spans."""
    base = root / "stf/reports" / profile
    files = {path.relative_to(root).as_posix(): path.read_bytes()
             for ext in ("json", "bin") for path in base.glob("*." + ext)}
    lines = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Reject missing, additional and modified files before using any input.
    if hashlib.sha256(lines.encode()).hexdigest() != PINS[profile]:
        raise ValueError(f"{base}: expected original cases at {verify.REVISION}")
    # Reuse the authenticated bytes for both members of each pair.
    for name in sorted(n[:-4] for n in files if n.endswith(".bin")):
        yield name, files[name + ".bin"], json.loads(files[name + ".json"])


def sequence(items, encode):
    """Preserve even noncanonical ordering in rejection examples."""
    return natural(len(items)) + b"".join(map(encode, items))


def digest(value):
    """Require a full hash or public key."""
    return octets(value, 32)


def guarantee(g):
    """Frame the report and its original credential sequence."""
    return report(g["report"]) + fixed(g["slot"]) + sequence(g["signatures"], credential)


def assignment(item):
    """Registration is distinct from the slot covered by the rotation check."""
    # An idle core occupies exactly one option byte.
    if item is None:
        return b"\0"
    return b"\1" + guarantee(item["guarantee"]) + fixed(item["registered_slot"])


def recent(row):
    """A recent record includes the accumulation superpeak before the state."""
    return (digest(row["header_hash"]) + digest(row["beefy_root"]) + digest(row["state_root"])
            + fixed(row["slot"]) + sequence(row["reported"], lambda r: digest(r["hash"]) + digest(r["exports_root"])))


def account(row):
    """Retain the complete 105-byte prior account in its numbered row."""
    s = row["data"]["service"]
    return (fixed(row["id"]) + fixed(s["version"], 1) + digest(s["code_hash"])
            + fixed(s["supervisor"]) + fixed(s["supervisor_creation_slot"])
            + b"".join(fixed(s[k], 8) for k in ("balance", "supervisor_balance", "min_item_gas",
                                                "min_memo_gas", "bytes", "deposit_offset"))
            + b"".join(fixed(s[k]) for k in ("items", "creation_slot", "last_accumulation_slot", "parent_service")))


def counters(state):
    """Encode the Reports projection of C(13) in tuple order."""
    cores = "da_load popularity imports extrinsic_count extrinsic_size exports bundle_size gas_used".split()
    services = ("provided_count provided_size refinement_count refinement_gas_used imports extrinsic_count "
                "extrinsic_size exports accumulate_count accumulate_transfer_count accumulate_gas_used").split()
    return (b"".join(natural(row[k]) for row in state["cores_statistics"] for k in cores)
            + sequence(state["services_statistics"],
                       lambda r: fixed(r["id"]) + b"".join(natural(r["record"][k]) for k in services)))


def spans(raw, source):
    """Withhold outputs and post-state, requiring exact paired binary framing."""
    xt, pre, result, post = (source[k] for k in ("input", "pre_state", "output", "post_state"))
    # Match the native digest pool before counting any wire rejection.
    if sum(len(g["report"]["results"]) for g in xt["guarantees"]) > 341:
        raise ValueError("incoming digest count exceeds adapter storage")
    recent_blocks = pre["recent_blocks"]
    context = (validators(pre["curr_validators"]) + validators(pre["prev_validators"])
               + b"".join(map(digest, pre["entropy"])) + sequence(pre["offenders"], digest)
               + sequence(recent_blocks["history"], recent)
               + sequence(recent_blocks["mmr"]["peaks"], lambda p: b"\0" if p is None else b"\1" + digest(p))
               + b"".join(sequence(pool, digest) for pool in pre["auth_pools"])
               + sequence(pre["accounts"], account))
    fields = (sequence(xt["guarantees"], guarantee), fixed(xt["slot"]), sequence(xt["known_packages"], digest),
              b"".join(map(assignment, pre["avail_assignments"])), context)
    # This isolated corpus starts with zero core counters and no services.
    if counters(pre) != bytes(8 * len(pre["auth_pools"]) + 1):
        raise ValueError("unexpected prior counters")
    # Only assignments and the two statistics projections may change.
    if any(pre[k] != post[k] for k in pre if k not in ("avail_assignments", "cores_statistics", "services_statistics")):
        raise ValueError("read-only context changed")
    # Require exact successful packages and sorted reporter keys.
    if "ok" in result:
        ok = result["ok"]
        output = (b"\0" + sequence(ok["reported"], lambda r: digest(r["work_package_hash"]) + digest(r["segment_tree_root"]))
                  + sequence(ok["reporters"], digest))
    # Compare rejection independently of the non-protocol error category.
    else:
        output = bytes((1, ERRORS.index(result["err"])))
        # Every rejected fixture must preserve the complete prior state.
        if pre != post:
            raise ValueError("rejection changed state")
    assignments = b"".join(map(assignment, post["avail_assignments"]))
    expected = b"".join(fields) + counters(pre) + output + assignments + context + counters(post)
    # Bind every projected span to the original binary representation.
    if raw != expected:
        raise ValueError("fixture framing mismatch")
    values, start = [], 0
    # Return original input bytes only, excluding all targets.
    for field in fields:
        values.append(raw[start:start + len(field)])
        start += len(field)
    return values, output + assignments + counters(post)


def native(out, *, level="-O3"):
    """Build the isolated adapter with the production admission logic."""
    imports = ["-I", "rx-stf=stf", "-I", "rx-types=types", "-I", "rx-codecs=codecs",
               "-I", "rx-crypto=lib/crypto", "-I", "rx-merkle=merkle"]
    lib = verify.build_library(out, HERE / "reportcases.xlls", imports, level=level)
    lib.rx_assignment_size.restype = lib.rx_reporter_size.restype = c.c_uint64
    lib.rx_reports.argtypes = [c.c_bool, c.POINTER(Span)] + [c.c_void_p] * 4 + [c.c_uint64]
    lib.rx_reports.restype = c.c_int64
    return lib


def transition(lib, full, values):
    """Check all destination bytes for both wire and admission failures."""
    cores = 341 if full else 2
    src = (Span * 5)(*(Span(v, len(v)) for v in values))
    sizes = [cores * lib.rx_assignment_size(), 3 * cores * lib.rx_reporter_size()]
    destinations = [(c.c_uint64 * ((n + 7) // 8))() for n in sizes]
    # Sentinel bytes are never read as typed values by the transition.
    for dest in destinations:
        c.memset(dest, 0xA5, c.sizeof(dest))
    # Bound output by old plus incoming wire data, keys, pairs and counters.
    cap = len(values[0]) + len(values[3]) + 512 * cores + 1024
    out, scratch = c.create_string_buffer(cap), c.create_string_buffer(cap)
    # A premature zero success tag must be observable on rejection.
    c.memset(out, 0xA5, cap)
    size = lib.rx_reports(full, src, *destinations, out, scratch, cap)
    # A missing context or failed serialization is never a protocol rejection.
    if size in (-2, 0):
        # Even a late rejection must leave both destinations intact.
        if any(bytes(d) != b"\xa5" * c.sizeof(d) for d in (*destinations, out)):
            raise ValueError("rejection changed destinations")
        return size
    # Successful calls publish only the serialized prefix.
    if not 0 < size <= cap:
        raise ValueError("fixture decode or staging failed")
    # Serialization has no permission to touch bytes past the published prefix.
    if out.raw[size:] != b"\xa5" * (cap - size):
        raise ValueError("serialization changed unused output bytes")
    return out.raw[:size]


def main():
    """Compare acceptance and successful bytes without supplying outcomes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as tmp:
        lib = native(Path(tmp), level="-O" + args.level)
        # Keep the two profiles and both rejection stages separate.
        for profile in PINS:
            accepted = rejected = wire = reports = signatures = reporters = 0
            # Pin the complete corpus before running any case.
            for name, raw, source in fixtures(args.root, profile):
                values, expected = spans(raw, source)
                result = transition(lib, profile == "full", values)
                # Compare packages, reporters, assignments and both counter sets.
                if expected[0] == 0:
                    # Reject any mismatch including an unexpected failure.
                    if result != expected:
                        raise ValueError(f"{name}: result or post-state differs")
                    accepted += 1
                    reports += len(source["input"]["guarantees"])
                    signatures += sum(len(g["signatures"]) for g in source["input"]["guarantees"])
                    reporters += len(source["output"]["ok"]["reporters"])
                # Only protocol rejections can satisfy a negative case.
                elif result in (0, -2):
                    rejected += 1
                    wire += result == -2
                # A nonempty output indicates unexpected admission.
                else:
                    raise ValueError(f"{name}: accepted invalid guarantees")
            print(f"{profile}: {accepted} accepted, {rejected} rejected ({wire} wire), "
                  f"{reports} reports, {signatures} signatures, {reporters} reporter keys")


# Allow focused adapter tests without executing the corpus.
if __name__ == "__main__":
    main()
