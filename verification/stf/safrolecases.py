#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check pinned isolated Safrole binary/JSON pairs with real ring verification."""

import argparse
from collections import Counter
import ctypes as c
import hashlib
import json
from pathlib import Path
import tempfile

from disputes import h, seq, validator
from preimages_cases import u32, verify
from safrolecheck import View, bander, linked, views

PINS = {
    "tiny": (25, 6, "1925ddb04061e3e20949d546e50e81e0436e31cb1cf985c261603f5b6d805b80"),
    "full": (29, 1023, "55fb266ab2eb5ad73868a9f9c3f2ac0a1f9c68f5a9cd1ff4faad376afcb0f961"),
}
ERRORS = ("bad_slot", "unexpected_ticket", "bad_ticket_order", "bad_ticket_proof",
          "bad_ticket_attempt", "useless_ticket", "duplicate_ticket")


def fixtures(root, profile):
    """Authenticate paths and both file types before interpreting any case."""
    count, _, pin = PINS[profile]
    folder = root / "stf/safrole" / profile
    files = {f.relative_to(root).as_posix(): f.read_bytes() for f in folder.iterdir() if f.suffix in (".bin", ".json")}
    manifest = "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    # Each profile has its own complete inventory, independent of the SRS.
    if len(files) != 2 * count or hashlib.sha256(manifest.encode()).hexdigest() != pin:
        raise ValueError(f"{profile} requires unchanged pairs at {verify.REVISION}")
    # Reuse the authenticated bytes without reopening files.
    for name in sorted(n for n in files if n.endswith(".bin")):
        yield name, files[name], json.loads(files[name[:-4] + ".json"])


def ticket(item):
    """A stored ticket ends with its entry byte."""
    return h(item["id"]) + bytes([item["attempt"]])


def submission(item):
    """A submission begins with its entry byte."""
    return bytes([item["attempt"]]) + verify.octets(item["signature"], 784)


def state(s):
    """Rebuild the ASN.1 state in its original field order."""
    series = s["gamma_s"]
    # Fixed schedule lengths are implicit in the selected profile.
    if "keys" in series:
        sealers = b"\x01" + b"".join(map(h, series["keys"]))
    # Ticketed schedules retain both identifiers and attempts.
    else:
        sealers = b"\x00" + b"".join(map(ticket, series["tickets"]))
    keys = b"".join(seq(s[k], validator) for k in ("lambda", "kappa", "gamma_k", "iota"))
    return (u32(s["tau"]) + b"".join(map(h, s["eta"])) + keys + seq(s["gamma_a"], ticket) +
            sealers + verify.octets(s["gamma_z"], 144) + seq(s["post_offenders"], h))


def markers(output):
    """Rebuild optional epoch and winning ticket markers."""
    epoch, winners = output["epoch_mark"], output["tickets_mark"]
    data = bytes([epoch is not None])
    # An epoch marker has two hashes and a counted sequence of key pairs.
    if epoch is not None:
        data += h(epoch["entropy"]) + h(epoch["tickets_entropy"])
        data += seq(epoch["validators"], lambda v: h(v["bandersnatch"]) + h(v["ed25519"]))
    return data + bytes([winners is not None]) + b"".join(map(ticket, winners or []))


def frame(raw, source):
    """Validate all wire bytes, returning only the input prefix to the verifier."""
    xt = source["input"]
    prior = state(source["pre_state"])
    prefix = u32(xt["slot"]) + h(xt["entropy"]) + seq(xt["extrinsic"], submission) + prior
    post = state(source["post_state"])
    output = source["output"]
    code = output.get("err")
    # Error codes authenticate the pair. The GP specifies only rejection.
    if code is not None:
        encoded = bytes([1, ERRORS.index(code)])
        expected = None
        # A rejected step must preserve the complete prior state.
        if prior != post:
            raise ValueError("rejected fixture changed state")
    # On success compare the entire marker payload and every state byte.
    else:
        payload = markers(output["ok"])
        encoded = b"\x00" + payload
        expected = payload + post
    # A missing or extra byte anywhere invalidates the pair.
    if raw != prefix + encoded + post:
        raise ValueError("binary/JSON framing mismatch")
    return raw[:len(prefix)], code, expected


def isolated(lib, root, profile):
    """Reject harness errors even on negative cases, checking every sentinel byte."""
    bander.initialize(lib, root, PINS[profile][1])
    fn = lib.rx_safrole_cases
    fn.argtypes = [c.c_bool, c.POINTER(View), c.c_void_p, c.c_void_p, c.c_uint64]
    fn.restype = c.c_int64
    cap = 2 << 20
    work = c.create_string_buffer(2 * cap)
    sentinel = b"\xa5" * cap
    counts = Counter()
    # The native call receives neither output nor posterior state.
    for name, raw, source in fixtures(root, profile):
        prefix, code, expected = frame(raw, source)
        dst = c.create_string_buffer(sentinel, cap)
        n = fn(profile == "full", views(prefix), dst, work, cap)
        size = -1 if expected is None else len(expected)
        # A short or altered result and any write beyond it are both failures.
        if n != size or dst.raw != (expected or b"") + sentinel[max(size, 0):]:
            raise ValueError(f"{name} expected {code or size}, got {n} or destination mismatch")
        counts[code or "success"] += 1
        # Count only proofs from accepted batches.
        if code is None:
            counts["accepted_tickets"] += len(source["input"]["extrinsic"])
    return counts


def main():
    """Run separately on merged master at both optimization levels."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    root = parser.parse_args().root
    path = bander.build()
    # Separate consumer paths prevent accidental reuse of the first image.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=verify.ROOT / "build") as directory:
            lib = linked(Path(directory), "safrolecases.xlls", level, path)
            # Tiny and full use distinct ring capacities with the same SRS.
            for profile in PINS:
                print(level, profile, json.dumps(isolated(lib, root, profile), sort_keys=True))


# Allow focused checks to import the authenticated framing helpers.
if __name__ == "__main__":
    main()
