# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run the pinned SQLite query fixture at both optimization levels."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "storage"))
from transactions import exercise

# Keep fixture imports side-effect free for other verification drivers.
if __name__ == "__main__":
    exercise(HERE / "query.xlls", "rx_query")
