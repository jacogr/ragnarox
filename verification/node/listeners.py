# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise six independent pairs of native IPv6 loopback listeners."""

import argparse
from contextlib import ExitStack
import errno
from pathlib import Path
import shutil
import signal
import socket
import tempfile

from layout import ROOT, encode
from lifecycle import once, rejected, require, running


def reserve(port=0):
    """Allocate a loopback UDP socket and close it on failed bind."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    # Give the caller ownership only after a successful bind.
    try:
        sock.bind(("::1", port))
        return sock
    # Close a partial reservation before forwarding the failure.
    except OSError:
        sock.close()
        raise


def occupied(port):
    """Require the kernel to confirm exclusive ownership of the exact port."""
    # A second bind must fail while the listener is live.
    try:
        with reserve(port):
            raise RuntimeError(f"unoccupied port {port}")
    # Only address contention confirms the expected listener.
    except OSError as error:
        require(error.errno == errno.EADDRINUSE, error)


def layout():
    """Choose distinct ports before releasing any reservation."""
    with ExitStack() as stack:
        ports = [stack.enter_context(reserve()).getsockname()[1] for _ in range(12)]
    return ports, encode(ports)


def check(runtime, binary, configs):
    """Verify partial bind cleanup, independent ownership and restart."""
    ports, payload = layout()
    overlay = runtime / "public.rxl"
    commands = []
    # Each child sees only its own archive, supplied configuration and shared layout.
    for index in range(6):
        data = runtime / str(index)
        data.mkdir(mode=0o700)
        config = runtime / f"{index}.rxn"
        shutil.copyfile(configs / config.name, config)
        once([binary, "init", data, config], 0)
        commands.append([binary, "run", data, config, "--loopback", overlay])

    # Reject truncation, suffixes, wrong profile, reserved or duplicate ports and changed pins.
    for invalid in (payload[:-1], payload + b"x", b"BAD!" + payload[4:],
                    payload[:4] + bytes(2) + payload[6:],
                    payload[:4] + payload[6:8] + payload[6:],
                    payload[:-1] + bytes([payload[-1] ^ 1])):
        overlay.write_bytes(invalid)
        rejected(commands[0])
    overlay.write_bytes(payload)
    # Force failure after the standard listener has already bound.
    with reserve(ports[6]):
        rejected(commands[0])
        with reserve(ports[0]):
            pass

    with ExitStack() as stack:
        owners = [stack.enter_context(running(c, signal.SIGTERM)) for c in commands[:5]]
        # Stop and restart only the last owner.
        for stop in (signal.SIGINT, signal.SIGTERM):
            with running(commands[5], stop):
                # The two profiles occupy different sockets on every node.
                for port in ports:
                    occupied(port)
            require(all(p.poll() is None for p in owners), "unrelated owner exited")
    # Every port must be available after shutdown.
    with ExitStack() as stack:
        for port in ports:
            stack.enter_context(reserve(port))
    print("six standalone nodes, twelve listeners, partial bind and restart passed")


def main():
    """Copy the executable into a disposable toolchain-free runtime directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        runtime = Path(directory)
        binary = runtime / "ragnarox"
        shutil.copy(options.binary, binary)
        check(runtime, binary, options.configs)


# Imports must never launch a process.
if __name__ == "__main__":
    main()
