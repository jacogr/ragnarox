# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run the native storage and recovery fixtures in isolated directories."""

import native_custody
import native_history
import native_progress
import native_transactions


def main():
    """Use the same optimized builds for local and master verification."""
    # Keep a separate bridge and owner lifetime for each independent suite.
    for suite in (native_transactions, native_history, native_progress, native_custody):
        suite.exercise("-O3")


# Imports must never start a fixture or a child process.
if __name__ == "__main__":
    main()
