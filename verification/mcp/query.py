# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run the pinned SQLite query fixture at both optimization levels."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "storage"))
from fixture_runner import invoke, native, workspace


def exercise(level):
    """Keep the query executable independent of the SQL fault and ballot drivers."""
    source = HERE / "query.xlls"
    with workspace() as directory:
        out = Path(directory)
        invoke(native(out, source, level), source, "rx_query", out, level)
        print(level, source, "passed")


# Keep fixture imports side-effect free for other verification drivers.
if __name__ == "__main__":
    # Give each configuration a fresh archive.
    for level in ("-O0", "-O3"):
        exercise(level)
