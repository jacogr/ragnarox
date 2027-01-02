# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build and independently check a disposable native Tiny query fork."""

import argparse
import ctypes as c
from hashlib import sha256
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "storage"))
from fixture_runner import workspace
from packing import tree
from payload import natural, verify
from prefix import le, tip
from publication import operation
from restart import PROFILE, digest, read_native_stopped, require

# This structural fork has a zero Tiny header and no signing authority.
GENESIS = digest(bytes(297))


def identity():
    """Give each private store an independent instance and full-mode Tiny identity."""
    return os.urandom(32) + GENESIS + sha256(PROFILE).digest() + bytes(1)


def expected(store_id, moved=False):
    """Derive the exact ordered transactions independently of the fixture and files."""
    def seal(body):
        """Append the archive checksum."""
        return body + digest(body)

    def field(value):
        """Frame each variable-length value, including the empty sibling value."""
        return natural(len(value)) + value

    def catalog(count, revision, best, eligible):
        """Only the best pointer moves after the three imports."""
        return seal(b"RXM1" + PROFILE + le(count) + le(revision) + le(0)
                    + GENESIS + best + GENESIS + bytes([eligible]))

    rows, targets = {}, []
    head = tip(store_id, 0, 0, bytes(32), b"")
    end = 0
    # The genesis clock and immutable block, link and index precede the catalog upsert.
    for slot, value in enumerate((b"genesis", b"", b"right")):
        root = tree({bytes(31): value})[0]
        # Genesis has neither a transition sealer nor an extrinsic suffix.
        if slot == 0:
            prior = root
            header = wire = bytes(297)
            sealer = b""
            changes = [(b"T", seal(le(0)))]
        # Both signed prefixes reference genesis and its posterior, never each other.
        else:
            header = GENESIS + prior + bytes(32) + bytes([slot]) + bytes(200)
            wire = header + bytes(8)
            sealer = b"0123456789abcdefghijklmnopqrstuv"
            changes = []
        target = digest(header)
        targets.append(target)
        record = seal(b"RXB1" + PROFILE[:8] + target + root + field(wire) + field(sealer)
                      + field(b"") + le(1) + bytes(31) + field(value))
        index = b"I" + le(slot)
        changes.extend([(b"B" + target, record), (b"H" + target, seal(root + record[-32:] + header)),
                        (index, seal(index + target)), (b"M", catalog(slot + 1, slot + 1, GENESIS, slot == 0))])
        rows.update(changes)
        payload = b"".join(operation(k, v, k == b"M") for k, v in changes)
        end += len(head) + len(payload)
        head = tip(store_id, slot + 1, end, head[-32:], payload)
    # The service initially selects right, then optionally switches to left.
    for revision, branch in enumerate((2, 1) if moved else (2,), 4):
        rows[b"M"] = catalog(3, revision, targets[branch], True)
        payload = operation(b"M", rows[b"M"], True)
        end += len(head) + len(payload)
        head = tip(store_id, revision, end, head[-32:], payload)
    return head, rows


def check_stopped(directory, store_id, moved=False):
    """Compare every committed row and return the external pin for a fresh opener."""
    head, rows = expected(store_id, moved)
    require(read_native_stopped(directory, store_id=store_id, trusted_tip=head) == rows, "query rows")
    return head


def exercise(level):
    """Run the same genesis and sibling checks with a cold native reopen."""
    source = HERE / "query.xlls"
    with workspace() as directory:
        out = Path(directory)
        image = verify.build_library(out, source, ["-I", "rx-storage-tests=verification/storage"], level=level)
        image.rx_query.argtypes = [c.c_int, c.c_void_p, c.c_void_p]
        image.rx_query.restype = c.c_bool
        owner = out / "owner"
        owner.mkdir(mode=0o700)
        store_id = identity()
        head = c.create_string_buffer(213)
        fd = os.open(owner, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(image.rx_query(fd, store_id, head), "native query")
        finally:
            os.close(fd)
        require(head.raw == check_stopped(owner, store_id), "query receipt")
        print(level, source, "passed")


# Keep fixture imports side-effect free for other verification drivers.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3", "both"), default="3")
    requested = parser.parse_args().level
    # Use both levels only for explicit optimization diagnostics.
    for level in (("0", "3") if requested == "both" else (requested,)):
        exercise("-O" + level)
