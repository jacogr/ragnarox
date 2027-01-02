# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build isolated path-based fixtures without loading transaction fault controls."""

import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/trie"))
from verify import build_library

BUILD = ROOT / "build/storage"


def native(out, source, level):
    """Reuse the normal xllc and Clang flags with the pinned object."""
    modules = ("finality", "storage", "chain", "types", "codecs", "assurance", "audit", "stf",
               "work", "erasure", "merkle", "pvm", "guarantee", "lib/crypto")
    imports = [arg for path in modules for arg in ("-I", f"rx-{Path(path).name}={path}")]
    imports.extend(["-I", "vendor/xllc-bindings/bindings/libc"])
    imports.extend(["-I", "rx-storage-tests=verification/storage"])
    imports.extend(["-I", "rx-assurance-tests=tests/assurance"])
    return build_library(out, HERE / source, imports, level=level,
                         libraries=(BUILD / "sqlite3.o",))


def workspace():
    """Give each image its own directory, even without the object builder."""
    BUILD.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=BUILD)


def invoke(image, source, symbol, out, level):
    """Call the fixture with a fresh path and retain it for optional reopen checks."""
    run = getattr(image, symbol)
    run.argtypes = [c.c_char_p, c.c_uint64]
    run.restype = c.c_bool
    path = bytes(out / "test.sqlite")
    # Include the single terminating byte supplied by ctypes.
    if not run(path, len(path) + 1):
        raise ValueError(f"{level} failed {source}")
    return path
