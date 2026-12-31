# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Cross two real Tiny dials before pumping either standalone listener."""

import argparse
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import time

from lifecycle import ROOT, once, require
from listeners import layout


def read(child, size, deadline):
    """Bound even partial diagnostic records and premature shutdown."""
    result = bytearray()
    # Writes can be split across reads.
    while len(result) < size:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([child.stdout], [], [], remaining)[0],
                ("diagnostic timeout", child.pid, size))
        part = os.read(child.stdout.fileno(), size - len(result))
        require(part, ("early exit", child.pid, child.poll()))
        result.extend(part)
    return bytes(result)


@contextmanager
def owner(command):
    """Run an isolated owner and release both listener sockets even on timeout."""
    with subprocess.Popen(command, cwd=command[0].parent, env={"PATH": ""}, bufsize=0,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        # A failed barrier may still be blocking in a diagnostic read.
        try:
            yield child
            child.send_signal(signal.SIGTERM)
            require(child.wait(timeout=5) == 0, "unclean stop")
        # Never leave a child running after another participant failed.
        finally:
            # A clean stop has already reaped the owner.
            if child.poll() is None:
                child.kill()


def barrier(children, command):
    """Release both participants only after the preceding observations."""
    # The only inputs are single-byte scheduling commands.
    for child in children:
        require(child.stdin.write(bytes([command])) == 1, "command failed")


def exercise(children, keys):
    """Compare local handle generations only within their own process."""
    deadline = time.monotonic() + 5
    # Both listeners must be bound before waiting out the nonpreferred dial delay.
    for child in children:
        require(read(child, 1, deadline) == b"B", "missing bootstrap")
    time.sleep(5.1)
    barrier(children, 1)
    deadline = time.monotonic() + 5
    dials = [struct.unpack("=Q", read(child, 8, deadline))[0] for child in children]
    require(all(dials), "missing outbound reservation")
    barrier(children, 2)
    # No socket pump can precede both reservations.
    for child in children:
        require(read(child, 6, deadline) == b"ready\n", "failed startup")
    a, b = keys
    preferred = int(not ((a < b) ^ bool((a[31] ^ b[31]) & 128)))
    active, closed, probes = {}, set(), set()
    sent = False
    pipes = {child.stdout: i for i, child in enumerate(children)}
    # The real loser may close locally before the other manager polls its handshake.
    while len(probes) < 2:
        remaining = deadline - time.monotonic()
        require(remaining > 0, ("crossed timeout", dials, preferred, active, closed, probes))
        # Service either side first. Handles have no meaning on the opposite endpoint.
        for pipe in select.select(list(pipes), [], [], remaining)[0]:
            i = pipes[pipe]
            kind, handle = struct.unpack("=QQ", read(children[i], 16, deadline))
            require(handle and (i, handle) not in closed, "retired handle reused")
            # A completed close can displace an earlier nonpreferred greeting.
            if kind == 0:
                require(active.get(i) != handle, "preferred handle closed")
                require((handle == dials[i]) == (i != preferred), "wrong losing role")
                closed.add((i, handle))
                continue
            require(read(children[i], 32, deadline) == keys[1-i], "wrong peer")
            require(kind in (1, 2, 3, 4), "unknown event")
            initiated = kind in (2, 4)
            require(initiated == (handle == dials[i]), "unexpected dial generation")
            # Greetings on a provisional fallback cannot satisfy the winning grid.
            if kind <= 2:
                # Retain exactly one winning generation per endpoint.
                if initiated == (i == preferred):
                    require(i not in active, "replacement or duplicate preferred greeting")
                    active[i] = handle
            # A probe must arrive on the exact winner observed before its request.
            else:
                require(sent and active.get(i) == handle and i not in probes, "wrong delivery")
                probes.add(i)
        # Issue fresh CE 128 requests only after closing the authenticated loser.
        if not sent and closed and len(active) == 2:
            barrier(children, 3)
            sent = True
    print("outbound", dials, "preferred", preferred, "closed", sorted(closed),
          "UP 0 winners", active, "post-close CE 128 deliveries", sorted(probes))


def check(runtime, binary, configs):
    """Start validators zero and one on a required Tiny grid edge."""
    path = runtime / "public.rxl"
    payload = layout()[1]
    path.write_bytes(payload)
    keys = [payload[30+400*i:62+400*i] for i in range(2)]
    commands = []
    # Each child owns its own initialized archive and public identity.
    for index in range(2):
        data = runtime / str(index)
        data.mkdir(mode=0o700)
        config = runtime / f"{index}.rxn"
        shutil.copyfile(configs / config.name, config)
        once([binary, "init", data, config], 0)
        commands.append([binary, "run", data, config, "--loopback", path])
    with ExitStack() as stack:
        exercise([stack.enter_context(owner(command)) for command in commands], keys)


# Leave the checkout and toolchain outside the child runtime.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        runtime = Path(directory)
        binary = runtime / "ragnarox"
        shutil.copy(args.binary, binary)
        check(runtime, binary, args.configs)
