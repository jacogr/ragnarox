# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Signed controls for initial coverage across changing SQLite revisions."""

import ctypes as c
from pathlib import Path
import tempfile

from retained import HERE, ROOT, Voter, bind, build_library, jump, keys, packet, quorum, require, signed

BUSY, ERROR, COVERED, VISITED, COMMIT, HANDOFF, STALE, EXTENDED = range(-2, 6)


class Pass(c.Structure):
    """The frontier is private to one serialized writer and one pass."""

    _fields_ = [(name, c.c_uint64) for name in ("election", "ceiling", "after")]

    def visit(self, owner, expected, number=None, capacity=4096):
        """Check the exact status and the retry position on any failure."""
        before = bytes(self)
        status = owner.lib.rx_forward(owner.obj, c.byref(self), capacity)
        require(status == expected, f"round {number} returned {status}, expected {expected}")
        # A failed decision must not advance discovery.
        if status in (BUSY, ERROR, STALE):
            require(bytes(self) == before, "consumed after failure")
        # A raw visit must consume the expected manifest in byte order.
        if number is not None:
            require(self.after == number, f"visited {self.after} instead of {number}")


def churn(image, out):
    """Advance past R256 despite sixteen unrelated admissions and a short packet."""
    v = Voter(image, out / "churn")
    jump(v, 2, 0)
    quorum(v, 1, 1)
    v.send(signed(0, number=256))
    v.send(signed(0, number=30))
    v = v.reopen()
    scan = Pass()
    scan.visit(v, VISITED, 256)
    # Each new manifest sorts inside the initial key range.
    for number in range(10, 26):
        v.send(signed(1, number=number))
        scan.visit(v, STALE, 256)
        v.status(0, 0, 3)
    scan.visit(v, ERROR, 256, len(packet(head=1)) - 1)
    scan.visit(v, COMMIT, 1, len(packet(head=1)))
    scan.visit(v, STALE)
    v.status(1, 0, 3)
    # Continue on refreshed heads after the same-set commit.
    for number in (2, *range(10, 26), 30):
        scan.visit(v, VISITED, number)
    scan.visit(v, COVERED)
    v.close()


def service(image, out):
    """Schedule two visits per turn while adding one key ahead or behind."""
    # The set starts with R256, R1, R2 and eight future manifests.
    for ahead in (False, True):
        v = Voter(image, out / f"service-{ahead}")
        jump(v, 2, 0)
        quorum(v, 1, 1)
        initial = [256, 1, 2, *range(30, 38)]
        # Populate the future keys without filling the numeric gaps.
        for number in (256, *range(30, 38)):
            v.send(signed(0, number=number))
        v = v.reopen()
        scan = Pass()
        visited = []
        # There can be at most N complete nonterminal turns before coverage.
        for turn in range(1, len(initial) + 2):
            number = 128 + turn if ahead else 256 * (turn + 1)
            v.send(signed(1, number=number))
            v.status(int(1 in visited), 0, 3)
            # Service both slots unless the first finds the end.
            for slot in range(2):
                result = image.rx_forward(v.obj, c.byref(scan), 4096)
                # Absence terminates this pass only.
                if result == COVERED:
                    break
                expected = COMMIT if scan.after == 1 else VISITED
                require(result == expected, "forward decision")
                visited.append(scan.after)
                # Even the second slot requires a fresh decision snapshot.
                if result == COMMIT:
                    v.status(1, 0, 3)
            # No additional insertion precedes the second slot.
            if result == COVERED:
                break
        require(result == COVERED and len(visited) == len(set(visited)), "finite distinct visits")
        require(set(initial) <= set(visited), "initial coverage")
        require(turn == (12 if ahead else 7), "service turns")
        v.begin(2, number=3)
        scan.visit(v, BUSY)
        v.close()


def behind(image, out):
    """A fifth vote behind the frontier must be checked before fresh signing."""
    v = Voter(image, out / "behind")
    jump(v, 2, 0)
    # Four precommits leave R1 just short of a decision.
    for voter in range(5):
        v.send(signed(voter, 1, 1))
        # Reserve the fifth precommit for the last turn.
        if voter != 4:
            v.send(signed(voter, 2, 1))
    v = v.reopen()
    scan = Pass()
    scan.visit(v, VISITED, 1)
    scan.visit(v, VISITED, 2)
    v.send(signed(4, 2, 1))
    v.status(0, 0, 3)
    v.delayed(1)
    v.status(1, 0, 3)
    scan.visit(v, COVERED)
    v.begin(2, number=3)
    v.close()


def extension(image, out):
    """Revisit a skipped future round after an advancing catch-up."""
    v = Voter(image, out / "extension")
    jump(v, 2, 1)
    quorum(v, 256, 3)
    v = v.reopen()
    scan = Pass()
    scan.visit(v, VISITED, 256)
    jump(v, 300, 1)
    scan.visit(v, VISITED, 2)
    scan.visit(v, VISITED, 300)
    scan.visit(v, EXTENDED)
    require(scan.ceiling == 3, "changed eligibility during pass")
    fresh = Pass()
    fresh.visit(v, HANDOFF, 256)
    v = v.reopen()
    v.status(3, 1, 1)
    fresh.visit(v, STALE)
    Pass().visit(v, COVERED)
    v.close()


def main():
    """Exercise the standalone scanner without enabling the live driver."""
    # Verify both native optimization levels with independent signed stores.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            image = build_library(out, HERE / "retained.xlls", ["-I", "rx-live=verification/finality"],
                                  level=level, libraries=(ROOT / "build/storage/sqlite3.o",))
            bind(image)
            image.rx_forward.argtypes = [c.c_void_p, c.POINTER(Pass), c.c_uint64]
            image.rx_forward.restype = c.c_int64
            keys(image, out, Pass)
            churn(image, out)
            service(image, out)
            behind(image, out)
            extension(image, out)
            print(level, "forward coverage passed", flush=True)


# Imports must not start native work.
if __name__ == "__main__":
    main()
