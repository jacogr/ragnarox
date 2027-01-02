# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the unsigned native executable in disposable directories without listeners.

From a clean checkout with the node/README.md build dependencies and Node.js run
make setup
make node
cargo fetch --locked --manifest-path lib/crypto/bandersnatch/Cargo.toml
cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --target-dir build/bls --example public
python3 -B verification/node/public.py build/public-tiny

With the executable and public configurations already prepared run
python3 -B verification/node/plain_lifecycle.py build/ragnarox build/public-tiny
"""

import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import signal
import socket
import tempfile

from lifecycle import once, running, snapshot
from native_start import GENESIS, GEOMETRY, ROOT, digest, expected, history, require
from plain_owner import LEGACY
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
    for body in (b"BAD!" + raw[4:], raw[:4] + b"\x06" + raw[5:], raw[:-1],
                 raw[:400] + bytes([raw[400] ^ 1]) + raw[401:], raw + b"\0", bytes(65537)):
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
    # Seal both generations again after omitting each individual logical row.
    for batch, mutations in enumerate(batches):
        # Keep the original operation order for all surviving rows.
        for index in range(len(mutations)):
            damaged = list(batches)
            damaged[batch] = mutations[:index] + mutations[index+1:]
            broken, payload = history(identity, damaged)
            (db / "tip").write_bytes(broken)
            (db / "log").write_bytes(payload)
            refuse(run)
    (db / "tip").write_bytes(head)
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


def incompatible(binary, public, recovery, configs, work):
    """Check both archive boundaries with valid stores and a private stale endpoint."""
    data = work / "d"
    data.mkdir(mode=0o700)
    config = work / "0.rxn"
    shutil.copyfile(configs / config.name, config)
    (data / "caller").write_bytes(b"preserve me")
    native = data / "native"
    sql = data / "node.sqlite"
    endpoint = data / "mcp.sock"

    def denied(image, mode):
        """Check startup before any listener cleanup or database side effect."""
        before = snapshot(work)
        once([image, "init", data, config], 1)
        require(snapshot(work) == before, ("init changed files", image))
        once([image, mode, data, config, "--mcp"], 1)
        require(snapshot(work) == before, ("startup changed files", image, mode))

    def deny_public():
        """Both public entry points must reject every occupied native name."""
        denied(public, "run")
        denied(recovery, "recover")

    # Prove each public executable can open its own clean store before any refusal.
    require(len(bytes(data)) <= 94, "use a shorter checkout path for private sockets")
    for image, mode, name in ((public, "run", "p"), (recovery, "recover", "r")):
        control = work / name
        control.mkdir(mode=0o700)
        once([image, "init", control, config], 0)
        require((control / "node.sqlite").is_file(), ("expected SQLite", mode))
        with running([image, mode, control, config, "--mcp"], signal.SIGTERM):
            require((control / "mcp.sock").is_socket(), ("missing positive socket", mode))
            require(not (control / "native").exists(), ("unexpected native child", mode))
        require(not (control / "mcp.sock").exists(), ("socket survived stop", mode))
    once([binary, "init", data, config], 0)
    # Check ordinary readiness on the exact directory before introducing a stale endpoint.
    with running([binary, "run", data, config, "--mcp"], signal.SIGTERM):
        require(endpoint.is_socket(), "ordinary private socket")
    require(not endpoint.exists(), "ordinary socket survived stop")
    # Bind and close without unlinking, as after an interrupted private observer.
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(endpoint))
        endpoint.chmod(0o600)
    deny_public()
    saved = work / "saved"
    native.rename(saved)
    native.symlink_to(work / "absent")
    deny_public()
    native.unlink()
    native.mkdir(mode=0o700)
    deny_public()
    native.rmdir()
    native.write_bytes(b"occupied")
    deny_public()
    native.unlink()
    once([public, "init", data, config], 0)
    require(sql.is_file(), "missing public database")
    denied(binary, "run")
    # An otherwise valid database must not hide an incomplete archive or a dangling link.
    native.mkdir(mode=0o700)
    deny_public()
    native.rmdir()
    native.symlink_to(work / "absent")
    deny_public()
    native.unlink()
    saved.rename(native)
    deny_public()
    denied(binary, "run")


def main():
    """Isolate the executable and public inputs from the checkout."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("--public-images", nargs=2, type=Path, metavar=("PUBLIC", "RECOVERY"),
                        help="also check mutual refusal with explicit public and recovery images")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        work = Path(directory)
        binary = work / "ragnarox"
        shutil.copy(options.binary, binary)
        check(binary, options.configs, work)
        # No public image participates unless both paths were supplied explicitly.
        if options.public_images:
            public, recovery = work / "public", work / "recovery"
            shutil.copy(options.public_images[0], public)
            shutil.copy(options.public_images[1], recovery)
            incompatible(binary, public, recovery, options.configs, work)
            print("mutual archive refusal passed")
        print("unsigned native lifecycle passed")


# Importing this module never starts a process.
if __name__ == "__main__":
    main()
