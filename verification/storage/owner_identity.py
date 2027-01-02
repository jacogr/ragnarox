#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Interrupt descriptor identity checks on disposable private session fixtures."""

import argparse
import ctypes as c
from pathlib import Path
import shutil
import tempfile

from generation_copy import inventory, unchanged
from incremental import BUILD, require
from owner_batch import packet_for, prefix, provision
from owner_session import call, expired, fixed, instrument
from prefix_pair import directory
from stream_writer import history


def snapshot(root, case, count):
    """Match the exact independently accepted physical prefix."""
    h = prefix(case, count)
    require((root / "db/log").read_bytes() == h.log and
            (root / "db/tip").read_bytes() == h.tips[-1], "wrong durable prefix")


def retry(lib, parent, packet):
    """Only a fresh admitted owner may retry the identical outstanding packet."""
    handle = c.create_string_buffer(lib.rx_session_size())
    lib.metadata_start(0, 0, -1)
    call(lib, handle, packet, parent)
    require(lib.metadata_calls() == 22, "missing metadata observation")
    require(lib.rx_session_finish(handle), "retry finish")


def interrupted(lib, folder, case, seed, stage, index, action):
    """Exercise one reported failure or one inconsistent successful lookup."""
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        shutil.copytree(seed, root, dirs_exist_ok=True)
        handle = c.create_string_buffer(lib.rx_session_size())
        packet = packet_for(case, 3, 5, 6)
        with directory(root) as parent, (root / "db/tip").open("rb") as other:
            lib.metadata_start(0, 0, -1)
            # Finish one packet first so the next observation must match retained identities.
            if stage == "warm":
                call(lib, handle, packet, parent)
                packet = packet_for(case, 3, 6, 7)
            before = inventory(root)
            stable = fixed(root)
            lib.metadata_start(index, action, other.fileno())
            call(lib, handle, packet, None if stage == "warm" else parent, reject=True)
            require(lib.metadata_calls() >= index, "missed metadata call")
            expired(lib, handle, packet, parent)
            require(fixed(root) == stable, "changed owner or catalog")
            # The first eleven calls precede continuation, including both journal opens.
            if index <= 11 or stage == "lost":
                require(inventory(root) == before, "unexpected publication")
            # A failed final comparison withholds the reply after durable publication.
            else:
                snapshot(root, case, 7 if stage == "warm" else 6)
            retry(lib, parent, packet)
            snapshot(root, case, 7 if stage == "warm" else 6)


def replacement(lib, folder, case, seed, member, kind):
    """Keep the original inode alive while challenging a held gate or reopened name."""
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        root = Path(tmp)
        shutil.copytree(seed, root, dirs_exist_ok=True)
        handle = c.create_string_buffer(lib.rx_session_size())
        with directory(root) as parent:
            lib.metadata_start(0, 0, -1)
            call(lib, handle, packet_for(case, 3, 5, 6), parent)
            packet = packet_for(case, 3, 6, 7)
            path, saved = root / member, root / "saved"
            original = inventory(root)
            # An extra hard link changes link count without changing dev or ino.
            if kind == "alias":
                saved.hardlink_to(path)
            # Keep the original name reachable for restoration after the refusal.
            else:
                path.rename(saved)
                # A symlink to the correct inode still violates no-follow lookup.
                if kind == "symlink":
                    path.symlink_to(saved)
                # A new directory can contain the very same child objects.
                elif saved.is_dir():
                    path.mkdir()
                    # Preserve every child identity to isolate the directory comparison.
                    for child in list(saved.iterdir()):
                        child.rename(path / child.name)
                # Leave missing names absent through refusal. Only copies get new inodes.
                elif kind == "copy":
                    shutil.copyfile(saved, path)
            with unchanged(root):
                call(lib, handle, packet, reject=True)
                expired(lib, handle, packet, parent)
            # Only the test fixture restores the original names after terminal cleanup.
            if kind == "alias":
                saved.unlink()
            # Return the original directory entry to its exact name.
            else:
                # Restore moved children before replacing the empty test directory.
                if path.is_dir() and not path.is_symlink():
                    # No copied child can stand in for the prior locked inode.
                    for child in list(path.iterdir()):
                        child.rename(saved / child.name)
                    path.rmdir()
                # Remove only the test-created link or file.
                elif kind != "missing":
                    path.unlink()
                saved.rename(path)
            require(inventory(root) == original, "fixture restoration")
            retry(lib, parent, packet)
            snapshot(root, case, 7)


def main():
    """Cover both complete passes on fresh, lost-reply and warm submissions."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    level = parser.parse_args().level
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        lib = instrument(folder, "-O" + level, metadata=True)
        lib.metadata_start.argtypes = [c.c_int] * 3
        lib.metadata_start.restype = None
        lib.metadata_calls.restype = c.c_int
        seed = folder / "seed"
        seed.mkdir()
        case = history(seed)
        provision(lib, case, 3, 5)
        lost = folder / "lost"
        shutil.copytree(seed, lost)
        with directory(lost) as parent:
            retry(lib, parent, packet_for(case, 3, 5, 6))
        # Interrupt every fstat and fstatat, including the final lost-reply reader.
        for stage in ("fresh", "lost", "warm"):
            # Fail one lookup per disposable copy of the exact starting state.
            for index in range(1, 23):
                interrupted(lib, folder, case, lost if stage == "lost" else seed, stage, index, 1)
        # Challenge both journal roles before publication and at final release.
        for index in (8, 10, 19, 21):
            interrupted(lib, folder, case, seed, "warm", index, 6)
        # Isolate device, inode, link count and type on both sides of log lookup.
        for action in (2, 3, 4, 5):
            # Only one of the held or named results is modified.
            for index in (8, 9):
                interrupted(lib, folder, case, seed, "warm", index, action)
        # Hold the original gate throughout every namespace substitution.
        for member in ("db", "owner", "db/lock", "db/log"):
            # Exercise new identities and links to unchanged objects separately.
            for kind in ("copy", "symlink"):
                replacement(lib, folder, case, seed, member, kind)
            # Directories do not have a fixed regular-file link count.
            if member in ("db/lock", "db/log"):
                replacement(lib, folder, case, seed, member, "alias")
                replacement(lib, folder, case, seed, member, "missing")
        print("verified session identities", level, "66 failures, 12 metadata mismatches, 12 namespace changes")


# Only disposable test fixtures are deliberately altered.
if __name__ == "__main__":
    main()
