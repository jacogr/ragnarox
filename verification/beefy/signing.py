# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public Tiny BEEFY signing against the durable GRANDPA fixture."""

from contextlib import contextmanager
import ctypes as c
from functools import cache
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(1, str(ROOT / "verification/finality"))
import live
from live import Voter, digest, require, views, packet, signed

RELEASE = ROOT / "build/bls/release"
PROVIDER = RELEASE / "examples/public"
LIBRARY = RELEASE / ("librx_bls.dylib" if sys.platform == "darwin" else "librx_bls.so")
MESSAGE = b"jam_beefy" + live.BELT


def external(index, message=MESSAGE):
    """Use a separate process with public test identities only."""
    data = struct.pack("<H", index) + message
    reply = subprocess.run([PROVIDER], input=data, capture_output=True, check=True).stdout
    require(len(reply) == 368, "provider response")
    return reply[:144], reply[144:256]


# Only cache the independent expected fields, never a provider callback.
expected_fields = cache(external)


def bind(image):
    """Bind the signing fixture and its independent finality bridge."""
    live.bind(image)
    ptr, size = c.c_void_p, c.c_uint64
    image.rx_sign_size.restype = size
    image.rx_sign.argtypes = [ptr, ptr, c.c_uint8, size, size, ptr, size, size]
    image.rx_sign.restype = c.c_int64
    image.rx_sign_queue.argtypes = [ptr, c.c_char_p, size]
    image.rx_sign_queue.restype = c.c_bool
    image.rx_sign_drain.argtypes = [ptr, ptr]
    image.rx_sign_drain.restype = c.c_bool


class Writer:
    """One serialized stream with a fresh callback channel on restart."""

    def __init__(self, image, path, head=3):
        """Adopt a multi-round proof on the structural fork."""
        self.lib = image
        self.v = Voter(image, path)
        self.path = path
        proof = packet(7, True, head=head)
        self.v.apply(5, proof)
        self.v.apply(3, proof)
        self.reopen()

    def reopen(self):
        """Lose the outstanding request and any volatile response."""
        self.v = self.v.reopen()
        self.response = None
        self.local = (c.c_uint64 * ((self.lib.rx_sign_size() + 7) // 8))()

    def call(self, mode, expected, *, cursor=0, position=0, identity=0, token=1, now=11, reply=None):
        """Check status independently from association and message comparisons."""
        key, signature = expected_fields(identity)
        # Repeated callbacks reuse the one response to the original request.
        if mode == 1 and reply is None:
            require(self.response is not None, "missing external reply")
            reply = self.response
        index = 3 if cursor else 1
        wire = (b"RXBI1" + digest(live.HEADERS[0]) + digest(live.HEADERS[index])
                + live.ROOTS[index] + digest(b"RXBR1" + live.ROSTERS[index]) + MESSAGE
                + struct.pack("<HH", 1, position) + signature)
        fields = views(key, MESSAGE, signature if reply is None else reply,
                       digest(live.HEADERS[index]), live.ROOTS[index], wire)
        result = self.lib.rx_sign(self.v.obj, self.local, mode, cursor, position, fields, token, now)
        require(result == expected, f"{self.path.name} mode {mode} returned {result}, expected {expected}")
        # A fresh publication must match the same recovered status and binding.
        if mode == 2:
            status = self.lib.rx_sign(self.v.obj, self.local, 3, cursor, position, fields, token, now)
            require(status == expected, f"{self.path.name} publication returned {status}")
        # Contact the public provider exactly once per acquired request.
        if mode == 0 and result > 0:
            provider_key, self.response = external(identity)
            require(provider_key == key, "provider identity")

    def queue(self, wire):
        """Retain a complete external GRANDPA envelope during signing."""
        require(self.lib.rx_sign_queue(self.local, wire, len(wire)), "queue")

    def drain(self):
        """Apply the queued writes before exposing cached signatures."""
        require(self.lib.rx_sign_drain(self.v.obj, self.local), "drain")


@contextmanager
def locked(path):
    """Hold the competing SQLite write lock in a separate OS process."""
    code = """
import sqlite3
import sys
db = sqlite3.connect(sys.argv[1])
db.execute("BEGIN IMMEDIATE")
print("locked", flush=True)
sys.stdin.readline()
db.rollback()
db.close()
"""
    # POSIX record locks are process-wide even across two SQLite builds.
    with subprocess.Popen([sys.executable, "-c", code, path], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as child:
        require(child.stdout.readline().strip() == "locked", "lock setup")
        # Always release the competing process on a test failure.
        try:
            yield
        # The child closes the transaction before subsequent operations.
        finally:
            child.communicate("\n", timeout=10)
            require(child.returncode == 0, "lock release")


def exercise(image, directory):
    """Recheck the same message on different finalized targets and keys."""
    w = Writer(image, directory / "same")
    w.call(0, 0, cursor=2)
    w.call(0, 0, position=6)
    w.call(0, 0, identity=1)
    w.call(0, 1)
    w.call(0, 0, cursor=1)
    w.call(1, 0, token=2)
    w.call(1, 1, now=12)
    w.call(1, 0)
    w.call(2, 1)
    w.call(2, 0, cursor=1)
    w.call(0, 0)
    w.call(0, 2, cursor=1)
    w.call(1, 0, cursor=1, token=1)
    w.call(1, 1, cursor=1, token=2, now=12)
    w.reopen()
    w.call(2, 1)
    w.call(2, 1, cursor=1)
    w.call(0, 0, cursor=1)
    # Position one belongs to identity two after the handoff.
    w.call(0, 0, cursor=1, position=1, identity=1)
    w.call(0, 1, cursor=1, position=1, identity=2)
    w.call(1, 1, cursor=1, position=1, identity=2, now=12)
    w.call(2, 1, cursor=1, position=1, identity=2)
    w.v.close()

    # Even a correct record checksum cannot authenticate a changed reply.
    with sqlite3.connect(w.path) as db:
        key = b"RXBS1" + digest(live.HEADERS[0]) + digest(live.HEADERS[1]) + bytes(2)
        row, = db.execute("SELECT v FROM rx WHERE k=?", (key,)).fetchone()
        payload = b"RXR1" + key + live.ROOTS[1] + external(0)[0] + MESSAGE + external(0)[1]
        require(row == payload + digest(payload), "reservation bytes")
        changed = payload[:-112] + external(1)[1]
        db.execute("UPDATE rx SET v=? WHERE k=?", (changed + digest(changed), key))
    db.close()
    w.v = Voter(image, w.path, False)
    w.call(2, 0)
    w.call(0, 0)
    w.call(2, 1, cursor=1)
    w.v.close()

    # A busy acquisition cannot expose a request. An interrupted completion
    # leaves the committed reservation closed after reopening.
    w = Writer(image, directory / "busy")
    # A refused acquisition leaves no durable row.
    with locked(w.path):
        w.call(0, 0)
    w.call(0, 1)
    # A refused completion cannot reopen a signing right.
    with locked(w.path):
        w.call(1, 0, now=12)
    w.reopen()
    w.call(2, 0)
    w.call(0, 0)
    w.v.close()

    # Timeout, dropped callback, wrong target and invalid replies stay closed.
    for name in ("timeout", "lost", "wrong", "invalid", "short", "revision"):
        w = Writer(image, directory / name, head=1 if name == "revision" else 3)
        w.call(0, 1)
        # Deliver an unrelated authenticated message through a competing writer.
        if name == "revision":
            w.v.send(signed(5, number=8))
        # A dropped callback never returns to the interrupted session.
        if name != "lost":
            reply = {"invalid": external(1)[1], "short": bytes(111)}.get(name)
            w.call(1, 0, now=16 if name == "timeout" else 12, cursor=int(name == "wrong"), reply=reply)
            w.call(1, 0, now=13)
        w.reopen()
        w.call(0, 0)
        w.call(2, 0)
        w.v.close()

    # Late retained conflicts must inhibit even a cryptographically valid row.
    for split in (False, True):
        w = Writer(image, directory / f"queue-{split}", head=1)
        w.call(0, 1)
        w.queue(signed(5, number=8))
        w.queue(signed(0, 1, 1, number=7, alternate=True))
        w.queue(signed(int(split), 2, 1, number=7, alternate=True))
        w.call(1, 1, now=12)
        w.call(2, 0)
        w.drain()
        w.call(2, int(not split))
        # A fresh restart must independently verify a historical completion.
        if not split:
            w.reopen()
            w.call(2, 1)
            w.call(0, 0)
        w.v.close()


def main():
    """Link the optional verifier separately from normal native tests."""
    live.configure(lambda slot, index: expected_fields(index)[0])
    names = ("beefy", "finality", "storage", "chain", "types", "codecs", "audit", "stf",
             "work", "assurance", "guarantee", "erasure", "merkle", "pvm", "lib/crypto")
    imports = [arg for path in names for arg in ("-I", f"rx-{Path(path).name}={path}")]
    imports.extend(["-I", "vendor/xllc-bindings/bindings/libc", "-I", "rx-live=verification/finality"])
    # Both builds use the same public provider and independent fresh stores.
    for level in ("-O0", "-O3"):
        # Each level starts without pending decisions or prior signatures.
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = live.build_library(out, HERE / "signing.xlls", imports, level=level,
                                       libraries=(ROOT / "build/storage/sqlite3.o", LIBRARY))
            bind(image)
            exercise(image, out)
            print(level, "durable BEEFY signing passed", flush=True)


# Keep provider execution behind the entry point.
if __name__ == "__main__":
    main()
