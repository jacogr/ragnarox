# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the native storage checks without linking a system SQLite."""

import ctypes as c
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/trie"))
from verify import build_library


def native(out, source, level):
    """Reuse the normal xllc and Clang flags with the pinned object."""
    modules = ("storage", "chain", "types", "codecs")
    imports = [arg for path in modules for arg in ("-I", f"rx-{path}={path}")]
    return build_library(out, HERE / source, imports, level=level,
                         libraries=(ROOT / "build/storage/sqlite3.o",))


def exercise(source, symbol):
    """Run one native fixture with a fresh database for each level."""
    # Keep the two optimization levels independent.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build/storage") as directory:
            out = Path(directory)
            image = native(out, source, level)
            run = getattr(image, symbol)
            run.argtypes = [c.c_char_p, c.c_uint64]
            run.restype = c.c_bool
            path = bytes(out / "test.sqlite")
            # Include the single terminating byte supplied by ctypes.
            if not run(path, len(path) + 1):
                raise ValueError(f"{level} failed {source}")
            print(level, source, "passed")


def main():
    """Exercise native contention, rollback, binary values and reopen."""
    exercise("transactions.xlls", "rx_transactions")


# Other storage fixtures reuse the same pinned build.
if __name__ == "__main__":
    main()
