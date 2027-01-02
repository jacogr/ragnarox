#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Lose native batch close and barrier results and overwrite the original packet."""

import argparse
import ctypes as c
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from generation_copy import unchanged
from incremental import BUILD, require
from owner_batch import bind, invoke, packet_for, provision, reject, success
from owner_checkpoint_faults import instrument
from payload import verify
from stream_writer import history


def overwrite(folder, level, source):
    """Poison every host byte after preflight in a disposable expanded image."""
    ir = folder / "freeze.ll"
    subprocess.run([BUILD / "xllc", "expand", source, "-o", ir], cwd=verify.ROOT, check=True)
    text = ir.read_text()
    start = text.index("define i1 @rx_batch(")
    lock = text.index("call i1 @rx_pair_lock(", start)
    require(start < text.index("call i1 @batch.preflight(", start) < lock, "preflight order")
    position = text.rindex("\n", start, lock) + 1
    poison = "\tcall void @batch_poison(ptr %src, i64 %length)\n"
    ir.write_text(text[:position] + poison + text[position:])
    clang = os.environ.get("CLANG") or str(Path(os.environ.get("LLVM_BIN", "")) / "clang")
    mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    library = folder / "freeze.so"
    subprocess.run([clang, mode, "-fPIC", level, ir, BUILD / "storage/sqlite3.o", "-o", library], check=True)
    lib = bind(c.CDLL(str(library)))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        case = history(root)
        provision(lib, case, 3, 5)
        packet = packet_for(case, 3, 5, 13)
        # Recovery must also use the captured bytes through the last comparison.
        for remaining in (8, 0):
            mutable = c.create_string_buffer(packet, len(packet))
            work = invoke(lib, root, mutable)
            require(work and work[8] == remaining and bytes(mutable) == bytes([85]) * len(packet), "freeze")
            require((root / "db/log").read_bytes() == case.old.log, "borrowed record")


def failures(lib, folder, seed, case, retry):
    """Replay the actual syscall sequence on independent disposable copies."""
    packet = packet_for(case, 3, 5, 13)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        shutil.copytree(seed, root, dirs_exist_ok=True)
        lib.rx_break(1000)
        require(invoke(lib, root, packet), "clean publication")
        calls = 1000 - lib.rx_remaining()
        lib.rx_break(0)
        require(8 <= calls < 1000, "missing calls")
    # No failed close or sync may release a receipt, including gate-last close.
    for index in range(1, calls + 1):
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            root = Path(tmp)
            shutil.copytree(seed, root, dirs_exist_ok=True)
            lib.rx_break(index)
            require(invoke(lib, root, packet) is None and not lib.rx_remaining(), "released receipt")
            tip = (root / "db/tip").read_bytes()
            visible = case.old.tips.index(tip)
            end = int.from_bytes(tip[109:117], "little")
            require((root / "db/log").read_bytes()[:end] == case.old.log[:end], "prefix damage")
            # Pending files and old-tip tails cannot be repaired.
            if (root / "db/pending").exists() or (root / "db/log").stat().st_size != end:
                require(not retry, "lost reply staged bytes")
                reject(lib, root, packet)
            # Every complete prefix can continue with the same frozen inputs.
            else:
                success(lib, root, case, 3, 5, 13, visible)
    return calls


def main():
    """Keep redirects entirely inside per-run disposable libraries."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    level = "-O" + parser.parse_args().level
    source = Path(__file__).with_suffix(".xlls").resolve()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        overwrite(folder, level, source)
        # Each operation family has an independent call count.
        for operation in ("close", "fsync"):
            lib = bind(instrument(folder, level, operation, source=source))
            with tempfile.TemporaryDirectory(dir=folder) as base:
                seed = Path(base)
                case = history(seed)
                provision(lib, case, 3, 5)
                with unchanged(seed):
                    fresh = failures(lib, folder, seed, case, False)
                success(lib, seed, case, 3, 5, 13, 5)
                with unchanged(seed):
                    retry = failures(lib, folder, seed, case, True)
                print(operation, fresh, retry)


# Never redirect operations in the ordinary image.
if __name__ == "__main__":
    main()
