# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise proposal acquisition and restart across separate native owners."""

import ctypes as c
import os
from pathlib import Path
import select
import subprocess
import sys

from fork_archive import journal
from history_model import proposal, SIGNER
from resident import Owner, bind, require
from restart import read_native_stopped


def receive(child):
    """Wait for one bounded admission response, independent of process exit."""
    require(select.select([child.stdout], [], [], 30)[0], "worker timeout")
    return child.stdout.read(1)


def release(child, command):
    """Separate the race for ownership from permission to publish."""
    child.stdin.write(command)
    child.stdin.flush()


def compete(image, root, store_id, txs, left, limits):
    """Hold the winner until every other process has tried the same trusted tip."""
    before = journal(store_id, txs)[0]
    txs.append([proposal(left, 10, 21, SIGNER)])
    after, rows, log = journal(store_id, txs)
    args = [sys.executable, "-B", __file__, image._name, root, store_id.hex(),
            before.hex(), after.hex(), *map(str, limits)]
    children = []
    # Reap all launched processes even if readiness or publication fails.
    try:
        # All workers load the bridge before any process takes the native lock.
        for _ in range(4):
            child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
            children.append(child)
            require(receive(child) == b"R", "worker startup")
        # No worker may publish until all four have attempted admission.
        for child in children:
            release(child, b"A")
        decisions = [receive(child) for child in children]
        require(sorted(decisions) == [b"N", b"N", b"N", b"Y"], decisions)
        winner = children[decisions.index(b"Y")]
        release(winner, b"P")
        require(winner.wait(timeout=30) == 11, "winner did not acquire")
        require(read_native_stopped(root, store_id=store_id, trusted_tip=after) == rows, "winner rows")
        # Each remaining worker makes exactly one proposal attempt on a fresh lease.
        for child in children:
            # The winner has already exited without closing its session.
            if child is winner:
                continue
            release(child, b"P")
            require(child.wait(timeout=30) == 12, "contender did not observe Pending")
    # Never leave a worker waiting for a command after a failed assertion.
    finally:
        # Limit cleanup to our own child handles.
        for child in children:
            child.kill()
            child.wait()
            child.stdin.close()
            child.stdout.close()
    check = subprocess.run(args, input=b"S", stdout=subprocess.PIPE, timeout=30)
    require(check.returncode == 12 and check.stdout == b"R", "pending lost across restart")
    require((root / "db/log").read_bytes() == log, "duplicate publication")
    require(read_native_stopped(root, store_id=store_id, trusted_tip=after) == rows, "restart rows")
    print("reservation race passed")


def worker():
    """Exit immediately after a single proposal, deliberately skipping graceful close."""
    image = bind(c.CDLL(sys.argv[1]))
    image.rx_attempt.argtypes = [c.c_void_p]
    image.rx_attempt.restype = c.c_uint8
    owner = Owner(image, Path(sys.argv[2]))
    identity, before, after = map(bytes.fromhex, sys.argv[3:6])
    limits = tuple(map(int, sys.argv[6:]))
    os.write(1, b"R")
    command = os.read(0, 1)
    admitted = False
    # The independent restart bypasses contention and expects the committed pin.
    if command == b"A":
        admitted = owner.try_open(before, identity=identity, limits=limits)
        os.write(1, b"Y" if admitted else b"N")
        require(os.read(0, 1) == b"P", "worker release")
    # A closed pipe must never authorize a proposal.
    else:
        require(command == b"S", "worker command")
    # Contenders and the independent restart must first reject the stale anchor.
    if not admitted:
        owner.open(before, identity=identity, limits=limits, reject=True)
        owner.open(after, identity=identity, limits=limits)
    result = image.rx_attempt(owner.p)
    os._exit(10 + result if result in (1, 2) else 255)


# Only explicitly launched worker processes run this path.
if __name__ == "__main__":
    worker()
