# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Replay 64 already-signed public Tiny children without a signing library."""

import argparse
import ctypes as c
from hashlib import sha256
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "verification" / part) for part in ("storage", "crypto")]
import bander
from resident import build_library
from restart import PROFILE, decode, digest, read_native_stopped, require, sealed

HISTORY, INSPECT, START, OCCUPIED, LOST_REPLY, REPLAY = range(6)
CHOICE, STALE, INTERRUPT, SELECT, LOST_SELECTION, RELOAD, STABLE = range(6, 13)
CAPTURE = "ce51c8f5b3842cbe17092681f06d606e71442402af825cfe1c4b4646e63d27ec"
PIN = bytes.fromhex("161748ef07cec83b05dd71d3c6a3c599ccb5b9966e7f05daf58f0955def32f7b")


def fixture():
    """Check all framing, public identities and parent slots before any native work."""
    data = (HERE / "epoch.bin").read_bytes()
    require(len(data) == 37602 and sha256(data).hexdigest() == CAPTURE, "public capture")
    at = 0

    def frame():
        """Consume exactly one complete wire."""
        nonlocal at
        n, = struct.unpack_from("<I", data, at)
        at += 4
        require(n <= len(data) - at, "short frame")
        at += n
        return data[at-n:at]

    raw = frame()
    header = bytes(32) + raw[44:76] + bytes(233)
    require(len(raw) == 15192 and digest(header) == PIN, "epoch anchor")
    state, _ = decode(raw, header, PIN, header[32:64], True)
    require(len(state) == 19, "genesis state")
    frames = data[at:]
    blocks = [(PIN, header)]
    parents = {0: PIN}
    # The second source has four slots which build on the penultimate slot.
    for start, end, gaps in ((11, 60, {11: 0}), (43, 56, {43: 41, 44: 42, 52: 50, 53: 51})):
        # Overwrite the slot map only after authenticating the selected parent.
        for slot in range(start, end + 1):
            wire = frame()
            require(len(wire) in (304, 753) and wire[-7:] == bytes(7), "empty extrinsic")
            require(int.from_bytes(wire[96:100], "little") == slot, "slot")
            require(wire[:32] == parents[gaps.get(slot, slot - 1)], "parent")
            parents[slot] = digest(wire[:-7])
            blocks.append((parents[slot], wire))
    require(at == len(data) and len({h for h, _ in blocks}) == 65, "capture extent")
    return b"RXN1\x02" + raw, frames, blocks


def library(out, inline):
    """Link the verifier providers and fail-only stubs into an isolated bridge."""
    bls = ROOT / "build/bls"
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline", "--manifest-path",
                    ROOT / "lib/crypto/bls/Cargo.toml", "--target-dir", bls], check=True)
    suffix = "dylib" if sys.platform == "darwin" else "so"
    providers = (bander.build(), bls / "release" / ("librx_bls." + suffix), HERE / "native_history.c")
    flags = ["-Dnode_" + name for name in ("public_tiny", "epoch_grid", "continuous",
                                           "continuous_long", "release_window")]
    # Use the same signed wires and checks for both branch storage layouts.
    if not inline:
        flags.append("-Dnode_history")
    lib = build_library(out, HERE / "native_history.xlls", flags, level="-O3", libraries=providers)
    srs = out / "stf/safrole/zcash-srs-2-11-uncompressed.bin"
    srs.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin", srs)
    bander.initialize(lib, out, 6)
    ptr, n = c.c_void_p, c.c_uint64
    lib.rx_native_history.argtypes = [c.c_int, ptr, ptr, ptr, n, ptr, n, n, n, n, c.c_bool, c.c_bool, c.c_uint8, ptr]
    lib.rx_native_history.restype = c.c_bool
    lib.rx_attempts.restype = n
    return lib


def verify(rows, config, blocks):
    """Compare every retained child including the siblings outside the best branch."""
    catalog = sealed(rows[b"M"])
    require(catalog[:52] == b"RXM1" + PROFILE and catalog[172:] == b"\x01", "eligible")
    require(int.from_bytes(catalog[52:60], "little") == len(blocks), "count")
    # Slot 42 is the last eligible slot before the two conflicting slot-43 headers.
    require(catalog[76:172] == PIN + blocks[32][0] + PIN, "heads")
    require(rows[b"RXN1"] == digest(config) and not any(k.startswith(b"P") for k in rows), "binding")
    # Verify both the accepted order and the full posterior commitment of each wire.
    for index, (target, wire) in enumerate(blocks):
        key = b"I" + struct.pack("<Q", index)
        require(sealed(rows[key]) == key + target, "index")
        link = sealed(rows[b"H" + target])
        raw = rows[b"B" + target]
        require(link[32:64] == raw[-32:] and digest(link[64:]) == target, "link")
        _, actual = decode(raw, link[64:], target, link[:32], index == 0)
        require(actual == wire, "wire")


def cursor(lib, root, config, frames):
    """Distinguish a required start from replay at the same one-record count."""
    from native_start import expected, history, le, seal

    identity = os.urandom(32) + PIN + sha256(PROFILE).digest() + b"\0"
    initial = [*expected(config, PIN), [(b"RXD1", digest(le(1)), False)]]
    db = root / "db"
    db.mkdir(parents=True, mode=0o700)
    (db / "lock").touch(mode=0o600)
    key = b"RXGJ" + le(2)

    def install(batches):
        """Install the independent pinned prefix only while the owner is stopped."""
        tip, log = history(identity, batches)
        (db / "log").write_bytes(log)
        (db / "tip").write_bytes(tip)
        return tip

    def step(pin, scenario):
        """Reopen with fresh buffers and check the returned tip even after a lost reply."""
        inspect = scenario in (INSPECT, REPLAY, CHOICE, STABLE)
        prior = (db / "log").read_bytes()
        result = c.create_string_buffer(213)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        # Bind this cursor attempt to the exact controller pin.
        try:
            ok = lib.rx_native_history(fd, identity, pin, config, len(config), frames, len(frames),
                                       1, 1, 65, False, inspect, scenario, result)
        # Release the borrowed descriptor before stopped-store validation.
        finally:
            os.close(fd)
        require(ok and not lib.rx_attempts(), ("cursor", scenario))
        # Neither inspection nor a refused writer may leave any appended data.
        if inspect or scenario in (OCCUPIED, STALE):
            require(result.raw == pin and (db / "log").read_bytes() == prior, "cursor changed")
        rows = read_native_stopped(root, store_id=identity, trusted_tip=result.raw)
        return result.raw, rows

    base = install(initial)
    _, original = step(base, INSPECT)
    pin, rows = step(base, START)
    selector = sealed(rows[b"F"])
    require(selector[:53] == b"RXGF1" + PIN + le(0) + le(1), "first electorate")
    require(len(selector) == 85, "authority digest")
    journal = sealed(rows[key])
    require(journal == key + bytes(40) + selector[5:] + PIN + config[49:81] + b"\0", "start")
    require(sealed(rows[b"RXGF"]) == b"RXGF" + le(2) + rows[key][-32:], "cursor tip")
    catalog = sealed(original[b"M"])
    require(rows[b"M"] == seal(catalog[:60] + le(2) + catalog[68:]), "cursor revision")
    changes = [(k, rows[k], k == b"M") for k in (b"F", key, b"RXGF", b"M")]
    tip, log = history(identity, initial + [changes])
    require(pin == tip and (db / "log").read_bytes() == log, "cursor transaction")
    step(pin, REPLAY)
    # Preserve the exact eligible cursor state before testing selection.
    prefix = initial + [changes]
    step(pin, CHOICE)
    pending = seal(catalog[:60] + le(3) + catalog[68:-1] + b"\0")
    same = install(prefix + [[(b"M", pending, True)]])
    step(same, CHOICE)
    step(same, STALE)
    selection(step, install, identity, prefix, db, frames)
    # A reply lost after publication must reopen at the new tip without a second write.
    again, restored = step(install(initial), LOST_REPLY)
    require(again == tip and restored == rows and (db / "log").read_bytes() == log, "lost reply")
    step(again, REPLAY)
    # A plausible start route cannot authorize replacement of an occupied cursor key.
    for occupied in (b"F", b"RXGF", key):
        damaged = install(initial + [[(occupied, rows[occupied], False)]])
        step(damaged, OCCUPIED)


def selection(step, install, identity, prefix, db, frames):
    """Stop between import and selection and check both possible acknowledgement failures."""
    from native_start import history, le, seal

    interrupted, rows = step(install(prefix), INTERRUPT)
    size, = struct.unpack_from("<I", frames)
    wire = frames[4:4+size]
    target = digest(wire[:-7])
    catalog = b"RXM1" + PROFILE + le(2) + le(3) + le(0) + PIN * 3 + b"\0"
    require(rows[b"M"] == seal(catalog), "interrupted catalog")
    keys = (b"B" + target, b"H" + target, b"I" + le(1), b"M")
    link = sealed(rows[keys[1]])
    require(link[64:] == wire[:-7] and sealed(rows[keys[2]]) == keys[2] + target, "child link")
    _, actual = decode(rows[keys[0]], link[64:], target, link[:32], False)
    require(actual == wire, "interrupted wire")
    imported = prefix + [[(k, rows[k], k == b"M") for k in keys]]
    pin, log = history(identity, imported)
    require(interrupted == pin and (db / "log").read_bytes() == log, "import only")
    chosen = seal(catalog[:60] + le(4) + catalog[68:108] + target + PIN + b"\x01")
    selected, committed = history(identity, imported + [[(b"M", chosen, True)]])
    # Each fresh recovery starts from the same ineligible catalog at revision three.
    for scenario in (SELECT, LOST_SELECTION, RELOAD):
        tip, recovered = step(install(imported), scenario)
        require(tip == selected and (db / "log").read_bytes() == committed, "one M commit")
        require(recovered == {**rows, b"M": chosen}, "selection altered unrelated rows")
        step(selected, STABLE)


def exercise(lib, root, config, frames, blocks, inline):
    """Reconstruct each prefix from disk with no retained owner or borrowed memory."""
    identity = os.urandom(32) + PIN + sha256(PROFILE).digest() + b"\0"
    zero = b"RXT1" + identity + bytes(48) + digest(b"")
    head = zero + digest(zero)
    attempts = 0

    def step(before, after, limit=65, *, short=False, positive=False, inspect=False):
        """Check exact handoff and absence of even shadowed writes on refusal."""
        nonlocal attempts, head
        log = root / "db/log"
        previous = log.read_bytes() if before == after else None
        result = c.create_string_buffer(213)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        # Borrow the directory descriptor for exactly one cold admission.
        try:
            ok = lib.rx_native_history(fd, identity, head, config, len(config), frames, len(frames),
                                       before, after, limit, short, inspect, HISTORY, result)
        # Release the controller descriptor on all refusal paths too.
        finally:
            os.close(fd)
        attempts += int(positive)
        require(ok and lib.rx_attempts() == attempts, (before, after, limit, short, lib.rx_attempts()))
        # Neither replay nor any guard or intercepted VRF may change the journal.
        if previous is not None:
            require(result.raw == head and log.read_bytes() == previous, "mutated replay")
        head = result.raw
        rows = read_native_stopped(root, store_id=identity, trusted_tip=head)
        verify(rows, config, blocks[:after])

    step(1, 64)
    step(64, 64, 64)
    # Only arena storage can model missing prepaid spare backing.
    if not inline:
        step(64, 64, short=True)
    step(64, 64, positive=True)
    step(64, 65)
    step(65, 65, 64)
    step(65, 65)
    step(65, 65)
    step(65, 65, 64, inspect=True)
    step(65, 65, inspect=True)
    step(65, 65, inspect=True)


def main():
    """Keep the native archive and build output private to one invocation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inline", action="store_true", help="use inline history and stack selection")
    inline = parser.parse_args().inline
    capture = fixture()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        out = Path(directory)
        root = out / "owner"
        root.mkdir(mode=0o700)
        lib = library(out, inline)
        # Keep binary node_continuous_long diagnostics off the controller terminal.
        with (out / "heads.trace").open("wb") as trace:
            saved = os.dup(2)
            # Capture diagnostics from both writable and inspection calls.
            try:
                os.dup2(trace.fileno(), 2)
                cursor(lib, out / "cursor", *capture[:2])
                exercise(lib, root, *capture, inline)
            # Restore the original diagnostic stream even on test failure.
            finally:
                os.dup2(saved, 2)
                os.close(saved)
        print("-O3 native cursor, selection, full history and capacity guards passed")


# Never open an archive merely by importing these checks.
if __name__ == "__main__":
    main()
