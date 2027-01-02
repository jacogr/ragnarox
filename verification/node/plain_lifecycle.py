# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the unsigned native executable in disposable directories without listeners.

From a clean checkout with the node/README.md build dependencies and Node.js run
make setup
make node-native-plain
cargo fetch --locked --manifest-path lib/crypto/bandersnatch/Cargo.toml
cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --target-dir build/bls --example public
python3 -B verification/node/public.py build/public-tiny

With the executable and public configurations already prepared run
python3 -B verification/node/plain_lifecycle.py build/ragnarox-native-plain build/public-tiny
"""

import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import signal
import tempfile

from lifecycle import once, running
from native_start import GENESIS, GEOMETRY, ROOT, digest, expected, history, require
from plain_owner import LEGACY, snapshot
from restart import read_native_stopped


def check(binary, configs, work):
    """Check fresh-process creation, failed admission, ownership and read-only restart."""
    data = work / "data"
    own = work / "own.rxn"
    raw = (configs / "0.rxn").read_bytes()
    require(raw[:5] == b"RXN1\0", "expected position zero")
    own.write_bytes(raw)
    init = [binary, "init", data, own]
    run = [binary, "run", data, own]
    native = data / "native"
    db = native / "db"

    def refuse(command):
        """Detect creation or replacement anywhere in the disposable fixture."""
        before = snapshot(work)
        once(command, 1)
        require(snapshot(work) == before, ("mutated on refusal", command))

    refuse(run)
    refuse(init)
    data.mkdir(mode=0o700)
    alias = work / "alias"
    alias.symlink_to(data)
    refuse(run)
    # Check aliases only inside the fixture. The owner probe tests root identity separately.
    for name in (data.name, alias, str(alias) + "/", str(data) + "/"):
        refuse([binary, "init", name, own])
    bad = data / "bad.rxn"
    # Invalid configuration must not create even a partial archive.
    for body in (raw[:-1], raw[:4] + b"\x06" + raw[5:], bytes(65537)):
        bad.write_bytes(body)
        refuse(init[:-1] + [bad])
    bad.write_bytes((configs / "1.rxn").read_bytes())
    # Reject every legacy sidecar independently before initialization.
    for name in LEGACY:
        member = data / name
        member.write_bytes(b"SQLite format 3\0")
        refuse(init)
        refuse(run)
        member.unlink()
    native.mkdir(mode=0o700)
    refuse(init)
    refuse(run)
    native.rmdir()
    caller = snapshot(data)
    once(init, 0)
    require(caller.items() <= snapshot(data).items(), "caller files changed")
    require(set(data.iterdir()) == {native, bad}, "unexpected top-level file")
    require(set(native.iterdir()) == {db}, "unexpected native member")
    require({p.name for p in db.iterdir()} == {"lock", "tip", "log"}, "unexpected database member")
    tip = (db / "tip").read_bytes()
    profile = sha256(b"ragnarox/node/profile/v1\x01" + GEOMETRY + digest(raw)).digest()
    # Only the local random label comes from disk. Derive both transactions independently.
    identity = tip[4:36] + GENESIS + profile + b"\0"
    batches = expected(raw)
    head, log = history(identity, batches)
    require(tip == head and (db / "log").read_bytes() == log, "noncanonical genesis")
    rows = read_native_stopped(native, store_id=identity, trusted_tip=head)
    require(rows == {key: value for batch in batches for key, value, _ in batch}, "genesis rows")
    refuse(init)
    refuse(run[:-1] + [bad])
    refuse([binary, "run", alias, own])
    # Detect mixed stores even after a successful creation.
    for name in (*LEGACY, "native/db/pending"):
        member = data / name
        member.touch()
        refuse(run)
        member.unlink()
    # Missing and truncated files must never be recreated or repaired.
    for member in sorted(db.iterdir()):
        saved = work / "saved"
        member.rename(saved)
        refuse(run)
        refuse(init)
        saved.rename(member)
    (db / "log").write_bytes(log[:-1])
    refuse(run)
    (db / "log").write_bytes(log)
    # Deny write access to every archive file throughout both fresh runs.
    for member in sorted(db.iterdir()):
        member.chmod(0o400)
    before = snapshot(data)
    with running(run, signal.SIGTERM) as owner:
        refuse(run)
        refuse(init)
        require(owner.poll() is None, "lost original owner")
    with running(run, signal.SIGINT):
        require(snapshot(data) == before, "restart changed archive")
    require(snapshot(data) == before, "shutdown changed archive")


def main():
    """Isolate the executable and public inputs from the checkout."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        work = Path(directory)
        binary = work / "ragnarox"
        shutil.copy(options.binary, binary)
        check(binary, options.configs, work)
        print("unsigned native lifecycle passed")


# Importing this module never starts a process.
if __name__ == "__main__":
    main()
