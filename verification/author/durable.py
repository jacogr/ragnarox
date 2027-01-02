# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise real proposal signing across native archive reopen and uncertain responses."""

import argparse
from copy import copy
import ctypes as c
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

from assemble import ROOT, HERE, native, linked, propose, fixture, ed25519, genesis, commitment
from assemble import View, views, verify, proof, digest, key

sys.path.insert(0, str(ROOT / "verification/storage"))
from resident import unchanged
from restart import TIP_SIZE, read_native_stopped, require


def bind(lib):
    """Use each image's own owner layout and callbacks."""
    ptr = c.c_void_p
    lib.rx_author_size.argtypes = []
    lib.rx_author_size.restype = c.c_uint64
    lib.rx_author_open.argtypes = [ptr, c.c_int, c.c_bool, ptr, ptr]
    lib.rx_author_close.argtypes = [ptr, ptr]
    lib.rx_author_open.restype = lib.rx_author_close.restype = c.c_bool
    return lib


class Archive:
    """Carry the exact tip across independently linked images, never a Store."""

    def __init__(self, path, n, header):
        """Bind one private fixture directory to its genesis and initial journal tip."""
        self.path = path
        path.mkdir(mode=0o700)
        profile = digest(b"author" + n.to_bytes(4, "little"))
        self.identity = os.urandom(32) + digest(header) + profile + bytes(1)
        initial = b"RXT1" + self.identity + bytes(48) + digest(b"")
        self.tip = initial + digest(initial)
        self.create = True

    def step(self, lib, operation, publishes):
        """Require admission and terminal close even when the operation must fail."""
        owner = c.create_string_buffer(lib.rx_author_size())
        candidate = c.create_string_buffer(TIP_SIZE)
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        # The parent stays borrowed until the native call returns.
        try:
            require(lib.rx_author_open(owner, fd, self.create, self.identity, self.tip), "archive open")
            self.create = False
            # A rejected request must also release the locks cleanly.
            try:
                result = operation(owner)
            # Close failures are never valid application refusals.
            finally:
                require(lib.rx_author_close(owner, candidate), "archive close")
        # Release the caller-owned descriptor independently.
        finally:
            os.close(fd)
        head = candidate.raw
        # A committed reservation changes the physical tip even with unchanged heads.
        if publishes(result):
            generation = int.from_bytes(self.tip[101:109], "little")
            require(int.from_bytes(head[101:109], "little") == generation + 1, "publication count")
            require(head[117:149] == self.tip[-32:], "publication predecessor")
        # No rejection, cached reply or snapshot read can publish another record.
        else:
            require(head == self.tip, "unexpected publication")
        read_native_stopped(self.path, store_id=self.identity, trusted_tip=head)
        self.tip = head
        return result


def database(directory, level, n):
    """Build the isolated store for this profile."""
    paths = ("chain", "types", "codecs", "storage")
    imports = [arg for path in paths for arg in ("-I", f"rx-{path}={path}")]
    imports.extend(["-I", f"rx-fixture={HERE}"])
    lib = bind(verify.build_library(directory, HERE / "db.xlls", imports, level=level))
    fn = lib.rx_roundtrip
    fn.argtypes = [c.c_void_p, c.c_bool, c.c_bool, c.POINTER(View), c.POINTER(verify.Entry), c.c_void_p]
    fn.restype = c.c_bool
    raw = c.create_string_buffer(4 << 20)

    def store(archive, engine, wire, insert=True):
        """Check exact signed bytes, facts and map against a freshly reopened snapshot."""
        fields = views(wire, engine.root, engine.sealer, engine.accumulated)
        rows = verify.array(sorted(engine.state.items()))
        # This fixed-size adapter accepts exactly the sixteen synthetic chapters.
        if len(rows) != 16:
            raise ValueError("unexpected state shape")
        # Import and comparison must use different owners.
        if insert:
            require(archive.step(lib, lambda p: fn(p, n == 1023, True, fields, rows, raw), bool),
                    "failed import")
        require(archive.step(lib, lambda p: fn(p, n == 1023, False, fields, rows, raw), lambda _: False),
                "failed reopen")

    return store


def exercise(out, engine, fn, lib, store, n, keys, ed, ticket):
    """Test pending, completed and stale attempts in a single chain database."""
    state, _, _ = genesis(n, ticket, keys, ed)
    header = bytes(297)
    root = engine.start(header, state)
    archive = Archive(out / ("ticket" if ticket else "fallback"), n, header)
    store(archive, engine, header)
    calls = []
    delayed = []

    def authorize(rebuild, fields, index, domain, message):
        """Deliberately close and reopen across every external response."""

        def call(phase, parts):
            """Reopen only for reservation and completion, outside provider calls."""
            # Phase three only assembles bytes for the private transition.
            if phase == 3:
                return rebuild(phase, parts)

            def publishes(result):
                """Only fresh acquisition or a successful completion writes."""
                return (phase == 5 and result == bytes([1])) or (phase == 6 and bool(result))

            return archive.step(lib, lambda owner: rebuild(phase, parts, owner=owner), publishes)

        # The trusted genesis initializes both heads at revision one.
        fields.extend([(1).to_bytes(8, "little"), b""])
        stale = fields.copy()
        stale[15] = (2).to_bytes(8, "little")
        # No signer can run against an unobserved selection revision.
        if call(5, stale):
            raise ValueError("accepted stale revision")
        substituted = fields.copy()
        substituted[2] = bytes(32)
        # Bind both the actual posterior root and the full signing digest.
        if call(5, substituted) or call(7, fields):
            raise ValueError("unbound reservation")
        status = call(5, fields)
        # Repeated requests return a pending token or the original wire.
        if status != bytes([1]):
            return status
        calls.append(index)
        fields[14], _ = proof(index, domain, message)
        # Simulate a lost response after the signer may already have signed.
        if call(5, fields) != bytes([2]):
            raise ValueError("uncertain request reopened")
        broken = fields.copy()
        broken[14] = bytes(96)
        # A bad provider result cannot be cached or clear a reservation.
        if call(6, broken) or call(5, fields) != bytes([2]):
            raise ValueError("accepted bad seal or cleared intent")
        trial = copy(engine)
        trial.state = engine.state.copy()
        trial.headers = engine.headers.copy()
        fields[16] = call(3, fields)
        after, posterior = trial.step(fields[16], index)
        # Import in isolation before committing the exact signed proposal.
        if posterior != commitment(list(after.items())):
            raise ValueError("private transition root mismatch")
        changed = fields.copy()
        changed[16] = fields[16][:-1]
        # Acceptance of different bytes cannot complete this proposal.
        if call(6, changed) or call(5, fields) != bytes([2]):
            raise ValueError("completed a different transition")
        # Leave the third slot pending across a head change.
        if index == 3:
            delayed.append((call, fields))
            return bytes([2])
        wire = call(6, fields)
        # The only cached value allowed is the exact verified block.
        if not wire.startswith(message + fields[14]) or call(5, fields) != wire:
            raise ValueError("inconsistent completed replay")
        return wire

    def sign(slot):
        """Use the original genesis snapshot until a proposal is imported."""
        return propose(fn, engine, n, slot, keys[32 * slot:32 * (slot + 1)], slot, guard=authorize)

    first = sign(1)
    # Reconstruct the same request after reopening without calling the signer.
    if sign(1) != first or calls != [1]:
        raise ValueError("duplicate signing")
    second = sign(2)
    # Repeated uncertain requests must still fail closed.
    if sign(3) != bytes([2]) or sign(3) != bytes([2]) or calls != [1, 2, 3]:
        raise ValueError("retried uncertain signer")
    # Proposal completion alone never advances the snapshot.
    if engine.state != state or engine.root != root or tuple(engine.headers) != (header,):
        raise ValueError("proposal changed parent")
    after, actual = engine.step(first, 1)
    # Recompute the root before handing an accepted block to persistence.
    if actual != commitment(list(after.items())):
        raise ValueError("wrong first posterior")
    store(archive, engine, first)
    engine.start(header, state)
    store(archive, engine, header, insert=False)
    late, response = delayed[0]
    # Even a valid response cannot complete after another block changes heads.
    if late(6, response):
        raise ValueError("completed a stale intent")
    # Any newly imported block invalidates the old eligible revision.
    if sign(1) or sign(2) or sign(3) or calls != [1, 2, 3]:
        raise ValueError("released stale proposal")
    # A previously completed sibling is independently importable as history.
    sibling, actual = engine.step(second, 2)
    # Check the competing fork separately against the original parent.
    if actual != commitment(list(sibling.items())):
        raise ValueError("wrong sibling posterior")
    store(archive, engine, second)


def archive_only(out, lib, store, n):
    """Check cold admission across both images without requesting any signatures."""
    state = {key(i): bytes([i]) * (i * n * 16) for i in range(1, 17)}
    engine = SimpleNamespace(state=state, root=commitment(list(state.items())), sealer=b"", accumulated=b"")
    header = bytes(297)
    archive = Archive(out / "unsigned", n, header)
    initial = archive.tip
    store(archive, engine, header)
    committed = archive.tip
    # The author image must reject an earlier valid pin before exposing its Store.
    with unchanged(archive.path):
        archive.tip = initial
        # Require rejection at admission before running the callback.
        try:
            archive.step(lib, lambda _: True, lambda _: False)
        # A later refusal or a failed close cannot satisfy this check.
        except ValueError as error:
            require(str(error) == "archive open", error)
        # Stale admission is itself a failure, even if the bytes were preserved.
        else:
            raise ValueError("accepted stale pin")
        archive.tip = committed
        archive.step(lib, lambda _: True, lambda _: False)
        store(archive, engine, header, insert=False)


def main():
    """Run separately per capacity using only public test identities."""
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("profile", choices=["tiny", "full"])
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--archive-only", action="store_true", help="check unsigned cross-image reopen only")
    args = parser.parse_args()
    n = 6 if args.profile == "tiny" else 1023
    level = "-O" + args.level
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        out = Path(directory)
        (out / "author").mkdir()
        (out / "storage").mkdir()
        fn, lib = linked(out / "author", args.root, level, n, durable=True)
        bind(lib)
        store = database(out / "storage", level, n)
        # Keep the unsigned control independent of the public proof generator.
        if args.archive_only:
            archive_only(out, lib, store, n)
            print(level, n, "unsigned archive reopen passed")
            return
        keys = fixture(n)["keys"]
        ed, _ = ed25519(n, b"")
        engine = native(out, args.root, level, full=n == 1023)
        # Exercise each schedule with its own immutable genesis.
        for ticket in (False, True):
            exercise(out, engine, fn, lib, store, n, keys, ed, ticket)
        print(level, n, "durable authoring passed")


# Avoid opening databases on import.
if __name__ == "__main__":
    main()
