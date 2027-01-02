# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise one retained manifest per restore turn on isolated signed databases."""

from contextlib import closing
import ctypes as c
from pathlib import Path
import sqlite3
import sys
import tempfile
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/finality"))
from live import Voter, bind, build_library, packet, require, signed, stored_rows

BUSY, ERROR, END, VISITED, COMMIT, HANDOFF, STALE = range(-2, 5)


class Cursor(c.Structure):
    """Match the native revision, electorate and last visited round."""

    _fields_ = [(name, c.c_uint64) for name in ("revision", "election", "after")]

    def visit(self, owner, expected, number=None, capacity=4096):
        """Check the outcome and require every unsuccessful cursor to be retryable."""
        before = bytes(self)
        result = owner.lib.rx_visit(owner.obj, c.byref(self), capacity)
        require(result == expected, f"round {number} expected {expected}, got {result}")
        # A failed decision must not consume the manifest.
        if expected in (BUSY, ERROR, STALE):
            require(bytes(self) == before, "cursor moved on refusal")
        # A visit consumes exactly the requested manifest.
        if number is not None:
            require(self.after == number, f"visited {self.after} instead of {number}")


def jump(v, number, head):
    """Create a verified cursor gap without synthesizing absent rounds."""
    proof = packet(number, True, head=head)
    v.apply(5, proof)
    v.apply(3, proof)
    v.status(head, 0, number + 1)


def quorum(v, number, head):
    """Independently sign both phases under the original electorate."""
    # Five distinct positions exceed two thirds of the six Tiny voters.
    for voter in range(5):
        # Keep the two retained phases in the same round.
        for phase in (1, 2):
            v.send(signed(voter, phase, head, number=number))


def stale(image, out):
    """Detect both stale inputs and a fresh snapshot with an old bookmark."""
    v = Voter(image, out / "stale")
    Cursor(0, 0, 1).visit(v, ERROR)
    Cursor(0, 1, 0).visit(v, ERROR)
    cursor = Cursor()
    cursor.visit(v, END)
    Cursor(cursor.revision, 1, 0).visit(v, STALE)
    v.send(signed(0, number=256))
    Cursor().visit(v, STALE)
    v.status(0, 0, 1)
    cursor.visit(v, STALE)
    cursor = Cursor()
    cursor.visit(v, VISITED, 256)
    v.send(signed(1, number=65536))
    cursor.visit(v, STALE)
    v.status(0, 0, 1)
    cursor.visit(v, STALE)
    cursor = Cursor()
    cursor.visit(v, VISITED, 65536)
    cursor.visit(v, VISITED, 256)
    cursor.visit(v, END)
    v.begin(0)
    cursor.visit(v, BUSY)
    v.record()
    cursor.visit(v, BUSY)
    v.release()
    v.close()


def restore(image, out):
    """Skip a future round, retry a short proof and refresh after publication."""
    # Block 1 preserves the set while block 3 activates the next electorate.
    for base, head in ((0, 1), (1, 3)):
        v = Voter(image, out / f"restore-{base}")
        jump(v, 2, base)
        quorum(v, 1, head)
        v.send(signed(0, number=256))
        v = v.reopen()
        cursor = Cursor()
        cursor.visit(v, VISITED, 256)
        cursor.visit(v, ERROR, capacity=len(packet(head=head)) - 1)
        v.status(base, 0, 3)
        cursor.visit(v, HANDOFF if base else COMMIT, 1, len(packet(head=head)))
        cursor.visit(v, STALE)
        v = v.reopen()
        v.status(head, base, 1 if base else 3)
        # A new electorate discards the old cursor even with no new ballots.
        if base:
            cursor.visit(v, STALE)
            Cursor().visit(v, END)
            v.begin(1, target=4, election=1)
            v.record()
            v.release()
        # A same-set commit permits continuation on the exact next revision.
        else:
            cursor.visit(v, VISITED, 2)
            cursor.visit(v, END)
            again = Cursor()
            # A full second pass cannot repeat a commit or change the cursor.
            for number in (256, 1, 2):
                again.visit(v, VISITED, number)
            again.visit(v, END)
            require(again.revision == cursor.revision, "repeat decision")
        v.close()


def successive(image, out):
    """Continue through a same-set commit directly into a handoff."""
    v = Voter(image, out / "successive")
    jump(v, 3, 0)
    quorum(v, 2, 3)
    quorum(v, 1, 1)
    v = v.reopen()
    cursor = Cursor()
    cursor.visit(v, COMMIT, 1)
    v.status(1, 0, 4)
    cursor.visit(v, HANDOFF, 2)
    v = v.reopen()
    v.status(3, 1, 1)
    cursor.visit(v, STALE)
    Cursor().visit(v, END)
    v.close()


def keys(image, out, cursor_type=Cursor):
    """Insert malformed keys only while the native writer is closed."""
    v = Voter(image, out / "keys")
    prefix = b"L" + bytes(8)
    carry = bytes.fromhex("01000000000000ff")
    short = bytes.fromhex("01000000000001")
    rounds = [int.from_bytes(raw, "little") for raw in (carry, short + bytes(1), bytes([255]) * 8)]
    # Add genuine future ballots at the two neighboring keys and the end.
    for number in rounds:
        v.send(signed(0, number=number))
    v.close()
    # Neighboring sets must not affect discovery, even at the last round.
    with closing(sqlite3.connect(v.path)) as db:
        db.execute("insert into rx values (?,?)", (b"L" + bytes([1]) + bytes(8), b"x"))
        db.commit()
    v = Voter(image, v.path, False)
    cursor = cursor_type()
    # The successor with its full eight-byte suffix is a valid round.
    for number in rounds:
        cursor.visit(v, VISITED, number)
    cursor.visit(v, END)
    v.close()
    # Truncation after carry must fail before the corresponding valid key.
    for suffix in (short, b"", bytes(8), bytes(7) + b"\x01" + bytes(3)):
        key = prefix + suffix
        with closing(sqlite3.connect(v.path)) as db:
            db.execute("insert into rx values (?,?)", (key, b"x"))
            db.commit()
        v = Voter(image, v.path, False)
        cursor = cursor_type()
        # Only the malformed successor sorts after the first valid round.
        if suffix == short:
            cursor.visit(v, VISITED, rounds[0])
        before = stored_rows(v)
        cursor.visit(v, ERROR)
        v.close()
        require(stored_rows(v) == before, "failed lookup changed durable rows")
        with closing(sqlite3.connect(v.path)) as db:
            db.execute("delete from rx where k=?", (key,))
            db.commit()


def backlog(image, out, level):
    """Measure an intentionally last eligible proof and the next reservation."""
    # Compare an empty backlog with eight and sixty-four sparse predecessors.
    for count in (0, 8, 64):
        v = Voter(image, out / f"backlog-{count}")
        jump(v, 1024, 0)
        # Incomplete rounds sort before the complete proof at round 255.
        for number in range(1, count + 1):
            v.send(signed(0, 1, 0, number=number))
        quorum(v, 255, 1)
        v = v.reopen()
        cursor = Cursor()
        start = perf_counter_ns()
        cursor.visit(v, VISITED, 1024)
        # All unrelated rounds consume exactly one turn each.
        for number in range(1, count + 1):
            cursor.visit(v, VISITED, number)
        cursor.visit(v, COMMIT, 255)
        v.status(1, 0, 1025)
        cursor.visit(v, END)
        drained = perf_counter_ns()
        v.begin(2, number=1025)
        reserved = perf_counter_ns()
        print(level, count + 2, "manifests,", count + 3, "turns, drain ms",
              round((drained - start) / 1e6, 2), "reserve ms", round((reserved - drained) / 1e6, 2), flush=True)
        v.close()


def main():
    """Run separately from ordinary checks against the pinned SQLite object."""
    # Check the same cursor and signing outcomes with and without optimization.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
            out = Path(temp)
            image = build_library(out, HERE / "retained.xlls", ["-I", "rx-live=verification/finality"],
                                  level=level, libraries=(ROOT / "build/storage/sqlite3.o",))
            bind(image)
            image.rx_visit.argtypes = [c.c_void_p, c.POINTER(Cursor), c.c_uint64]
            image.rx_visit.restype = c.c_int64
            stale(image, out)
            restore(image, out)
            successive(image, out)
            keys(image, out)
            backlog(image, out, level)


# Importing fixture helpers must not launch a run.
if __name__ == "__main__":
    main()
