# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build and independently check a disposable native Tiny query fork."""

import argparse
import ctypes as c
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "storage"))
from fixture_runner import workspace
from fork_archive import catalog, identity, imports, journal
from payload import verify
from restart import read_native_stopped, require


def expected(store_id, moved=False):
    """Select right, then optionally move to the empty left sibling."""
    transactions, targets = imports(b"")
    # The service advances only the best pointer.
    for revision, branch in enumerate((2, 1) if moved else (2,), 4):
        transactions.append([(b"M", catalog(3, revision, targets[branch], True), True)])
    head, rows, _ = journal(store_id, transactions)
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
