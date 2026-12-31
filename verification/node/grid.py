# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check authenticated UP 0 greetings in the explicit node_trace build."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import select
import shutil
import signal
import tempfile
import time

from lifecycle import ROOT, once, require, running
from listeners import layout


def observe(children, keys):
    """Require every edge of the three-row, two-column Tiny grid."""
    expected = [{j for j in range(6) if i != j and (i // 2 == j // 2 or i % 2 == j % 2)}
                for i in range(6)]
    observed = [set() for _ in children]
    pending = [bytearray() for _ in children]
    pipes = {p.stdout: i for i, p in enumerate(children)}
    deadline = time.monotonic() + 15
    # The executable emits one raw authenticated key per greeting.
    while observed != expected:
        remaining = deadline - time.monotonic()
        require(remaining > 0, ("missing greetings", observed))
        # Consume all ready children before checking convergence.
        for pipe in select.select(list(pipes), [], [], remaining)[0]:
            i = pipes[pipe]
            fragment = os.read(pipe.fileno(), 4096)
            require(fragment, ("early exit", i))
            pending[i].extend(fragment)
            # Reads can split or combine the fixed-length records.
            while len(pending[i]) >= 32:
                peer = keys.get(bytes(pending[i][:32]))
                del pending[i][:32]
                require(peer in expected[i], ("unexpected greeting", i, peer))
                observed[i].add(peer)
    print("six nodes received all eighteen directed grid greetings")


def check(runtime, binary, configs):
    """Start independent owners, then read their diagnostic streams only."""
    overlay = runtime / "public.rxl"
    payload = layout()[1]
    overlay.write_bytes(payload)
    records = payload[28:]
    keys = {records[400*i+2:400*i+34]: i for i in range(6)}
    commands = []
    # Each process opens only its own initialized directory.
    for index in range(6):
        data = runtime / str(index)
        data.mkdir(mode=0o700)
        config = runtime / f"{index}.rxn"
        shutil.copyfile(configs / config.name, config)
        once([binary, "init", data, config], 0)
        commands.append([binary, "run", data, config, "--loopback", overlay])
    with ExitStack() as stack:
        owners = [stack.enter_context(running(c, signal.SIGTERM)) for c in commands]
        observe(owners, keys)


def main():
    """Run the opt-in grid check in a clean runtime directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        runtime = Path(directory)
        binary = runtime / "ragnarox"
        shutil.copy(options.binary, binary)
        check(runtime, binary, options.configs)


# No processes run on import.
if __name__ == "__main__":
    main()
