# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Extract valid public signatures from pinned JAM STF and RFC examples."""

import hashlib
import json
from pathlib import Path
import subprocess

from conformance import examples

REVISION = "3044cc34256adc5fad4699935d04c24a41e7e5cd"
REPO = "https://github.com/jam-conformance/jam-test-vectors.git"
RFC_URL = "https://www.rfc-editor.org/rfc/rfc8032.txt"
# Bind the full ordered key, signature and message stream, including duplicates.
GROUPS = {
    "assurances-tiny": (18, "557e71cf00f0f29547522d64d9124bd85dd76eb4166c3f0cc0b5c968142949ad"),
    "assurances-full": (3069, "42e833d5015b9169ddca9365e3de7d45f1d3cff94f3c3dd5e357c572299ade5a"),
    "reports-tiny": (74, "2821103f668fed66b98b99874810fcc5f46d931ce619c4185cb17b0cb462eae7"),
    "reports-full": (80, "3c06f04015015068b9a1e1598840865f6bb49532d67f43d671514c69efa071e8"),
    "judgments-tiny": (65, "c8a703aa5b5da0a8307cd877fceed48dfaf3dba066007a64b304810ba044704d"),
    "judgments-full": (8884, "dc0f12df775b5508afd7469c92ca5926e9c5c3dd9782723801be6091c486e1d4"),
    "culprits": (11, "e041486c402307466b469e776a717fb83d88cef632c032d44a69a245f2b771d2"),
    "faults": (8, "7ab60f698e00d01daad9f55a07a108f5c11bd5f3fd5511babaee37081eb5cba2"),
    "rfc8032": (5, "ea71f3be25fc4022bf7370472c8bede6c5d9d0510b01c509a6b2d51e1658d675"),
}


def acquire(folder):
    """Fetch only the required paths into an empty scratch directory."""
    root = folder / "vectors"
    subprocess.run(["git", "init", "-q", root], check=True)

    def git(*args):
        """Keep all fixture operations inside the temporary vector checkout."""
        subprocess.run(["git", *args], cwd=root, check=True)

    git("remote", "add", "origin", REPO)
    git("fetch", "--depth=1", "--filter=blob:none", "origin", REVISION)
    git("sparse-checkout", "set", "--no-cone", "/stf/assurances/*/*.json",
        "/stf/reports/*/*.json", "/stf/reports/*/*.bin", "/stf/disputes/*/*.json")
    git("checkout", "--detach", REVISION)
    subprocess.run(["curl", "-fsSL", "--retry", "4", RFC_URL, "-o", folder / "rfc8032.txt"], check=True)


def octets(value):
    """Recover the original bytes from a hexadecimal fixture field."""
    return bytes.fromhex(value.removeprefix("0x"))


def fixed(n):
    """Frame a slot or message length as a little-endian 32-bit value."""
    return n.to_bytes(4, "little")


def digest(data):
    """Compute the JAM BLAKE2b-256 digest of the original encoded payload."""
    return hashlib.blake2b(data, digest_size=32).digest()


def cases(folder, task, profile, expected):
    """Require the complete fixture inventory before selecting successful cases."""
    paths = sorted((folder / "vectors" / "stf" / task / profile).glob("*.json"))
    # Even missing negative cases indicate a different fixture inventory.
    if len(paths) != expected:
        raise ValueError(f"{task}/{profile}: expected {expected} fixtures, got {len(paths)}")
    # Preserve sorted fixture order for the pinned stream digest.
    for path in paths:
        case = json.loads(path.read_bytes())
        # Select by the published STF result before consulting any verifier.
        if "ok" in case["output"]:
            yield path, case["pre_state"], case["input"]


def assurances(folder, profile):
    """Reconstruct the parent and bitfield commitment for each assurer."""
    # Resolve signer indices against the state belonging to this assurance set.
    for _, state, data in cases(folder, "assurances", profile, 11):
        # Include every signature even when multiple validators sign the same message.
        for item in data["assurances"]:
            key = state["curr_validators"][item["validator_index"]]["ed25519"]
            message = b"jam_available" + digest(octets(data["parent"]) + octets(item["bitfield"]))
            yield octets(key), octets(item["signature"]), message


def validators(current, signed, active, previous):
    """Select the key set authorized for the signed epoch."""
    # Current-epoch signatures use the active validator set.
    if signed == current:
        return active
    # Only the immediately preceding epoch may use the previous set.
    if signed == current - 1:
        return previous
    raise ValueError("unexpected validator epoch")


def reports(folder, profile, epoch):
    """Hash the original report bytes, stopping before the slot and credentials."""
    # Pair each JSON credential list with its original binary report bytes.
    for path, state, data in cases(folder, "reports", profile, 60 if profile == "tiny" else 64):
        wire = path.with_suffix(".bin").read_bytes()
        guarantees = data["guarantees"]
        # The pinned successful cases have a single-byte sequence length.
        if len(guarantees) >= 128 or wire[0] != len(guarantees):
            raise ValueError(f"{path}: unexpected guarantee count")
        start = 1
        # Locate each report boundary using its complete signed credential trailer.
        for item in guarantees:
            credentials = item["signatures"]
            trailer = fixed(item["slot"]) + bytes([len(credentials)]) + b"".join(
                c["validator_index"].to_bytes(2, "little") + octets(c["signature"]) for c in credentials)
            end = wire.index(trailer, start)
            report = wire[start:end]
            # Check the independent JSON package hash at the start of the wire report.
            if not report.startswith(octets(item["report"]["package_spec"]["hash"])):
                raise ValueError(f"{path}: unexpected report boundary")
            start = end + len(trailer)
            keys = validators(data["slot"] // epoch, item["slot"] // epoch,
                              state["curr_validators"], state["prev_validators"])
            message = b"jam_guarantee" + digest(report)
            # Measure each credential separately with the key for its signer.
            for credential in credentials:
                key = keys[credential["validator_index"]]["ed25519"]
                yield octets(key), octets(credential["signature"]), message
        # The block slot must immediately follow the last guarantee.
        if wire[start:start + 4] != fixed(data["slot"]):
            raise ValueError(f"{path}: unexpected input slot")


def vote(item):
    """Use the validity domain corresponding to the signed vote."""
    return b"jam_valid" if item["vote"] else b"jam_invalid"


def disputes(folder, profile, epoch):
    """Separate verdict signatures from the two kinds of offender evidence."""
    rows = {"judgments": [], "culprits": [], "faults": []}
    # Use the prior state to interpret each verdict age.
    for _, state, data in cases(folder, "disputes", profile, 40 if profile == "tiny" else 42):
        evidence = data["disputes"]
        # All votes on a verdict share the target and validator epoch.
        for verdict in evidence["verdicts"]:
            keys = validators(state["tau"] // epoch, verdict["age"], state["kappa"], state["lambda"])
            # Keep both positive and negative judgments with their own domain.
            for item in verdict["votes"]:
                key = keys[item["index"]]["ed25519"]
                message = vote(item) + octets(verdict["target"])
                rows["judgments"].append((octets(key), octets(item["signature"]), message))
        # Offender evidence carries keys directly instead of validator indices.
        for kind in ("culprits", "faults"):
            # Culprits sign guarantees while faults sign votes.
            for item in evidence[kind]:
                domain = b"jam_guarantee" if kind == "culprits" else vote(item)
                rows[kind].append((octets(item["key"]), octets(item["signature"]),
                                   domain + octets(item["target"])))
    return rows


def encode(name, rows):
    """Reject altered, truncated or reordered groups before the benchmark starts."""
    count, checksum = GROUPS[name]
    data = bytearray()
    # Frame every occurrence, including repeated triples and empty messages.
    for key, signature, message in rows:
        # Prevent a short key or signature from moving the next field boundary.
        if len(key) != 32 or len(signature) != 64:
            raise ValueError(f"{name}: wrong signature or key width")
        data.extend(key + signature + fixed(len(message)) + message)
    # Require both the pinned number of records and the exact ordered payload.
    if len(rows) != count or hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"{name}: unexpected benchmark corpus")
    return data


def prepare(folder):
    """Assemble and authenticate each workload before handing it to Rust."""
    rows = {"rfc8032": examples(folder / "rfc8032.txt")}
    # Use the profile epoch length when resolving current and previous keys.
    for profile, epoch in (("tiny", 12), ("full", 600)):
        rows[f"assurances-{profile}"] = list(assurances(folder, profile))
        rows[f"reports-{profile}"] = list(reports(folder, profile, epoch))
        evidence = disputes(folder, profile, epoch)
        rows[f"judgments-{profile}"] = evidence.pop("judgments")
        # These two groups are identical across profiles. Verify that before sharing them.
        for name, items in evidence.items():
            # Reject changed evidence instead of dropping a distinct second profile.
            if rows.setdefault(name, items) != items:
                raise ValueError(f"{name}: profiles differ")
    # Index the expected inventory so a missing workload cannot be skipped.
    for name in GROUPS:
        (folder / f"{name}.dat").write_bytes(encode(name, rows[name]))
