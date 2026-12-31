# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind the public clock to the archive and check a cold cursor reopen."""

import argparse
from contextlib import closing
from pathlib import Path
import shutil
import signal
import sqlite3
import tempfile
import time

from lifecycle import ROOT, once, rejected, require, running
from listeners import layout


def records(directory):
    """Read only a stopped copy with no open journal."""
    uri = (directory / "node.sqlite").as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return dict(db.execute("SELECT k,v FROM main.rx"))


def exercise(binary, configs, root):
    """Use one validator before slot one so no neighboring process is needed."""
    image = root / "ragnarox"
    config = root / "0.rxn"
    overlay = root / "layout"
    data = root / "data"
    shutil.copy(binary, image)
    shutil.copyfile(configs / config.name, config)
    data.mkdir(mode=0o700)
    once([image, "init", data, config], 0)
    _, peers = layout()
    epoch = int(time.time()) + 600
    suffix = epoch.to_bytes(8, "little")
    command = [image, "run", data, config, "--loopback", overlay]
    # None of these inputs may initialize a signing cursor.
    for bad in (bytes(8), bytes([255]) * 8, suffix[:-1], suffix + b"RXP1"):
        overlay.write_bytes(peers + bad)
        rejected(command)
    initial = records(data)
    overlay.write_bytes(peers + suffix)
    with running(command, signal.SIGTERM):
        pass
    signed = records(data)
    require(b"RXD1" in signed and signed[b"M"] != initial[b"M"], "missing selected profile")
    # Changed epoch and downgrade attempts cannot silently reopen the archive.
    for bad in (peers, peers + (epoch + 1).to_bytes(8, "little")):
        overlay.write_bytes(bad)
        rejected(command)
    rejected(command[:4])
    _, other_ports = layout()
    overlay.write_bytes(other_ports + suffix)
    with running(command, signal.SIGINT):
        pass
    require(records(data) == signed, "endpoint rotation changed signed history")
    # Independently remove the profile row and each piece of the new voting cursor.
    for index, key in enumerate(sorted(set(signed) - set(initial))):
        damaged = root / str(index)
        shutil.copytree(data, damaged)
        with closing(sqlite3.connect(damaged / "node.sqlite")) as db:
            db.execute("DELETE FROM main.rx WHERE k=?", (key,))
            db.commit()
        rejected([image, "run", damaged, config, "--loopback", overlay])
    print("verified signed profile, endpoint rotation, cursor recovery and missing rows")


# A fresh directory ensures that no project assets are present at runtime.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        exercise(args.binary, args.configs, Path(directory))
