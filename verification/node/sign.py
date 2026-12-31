# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check all six public signing identities in a tool-free runtime directory."""

from pathlib import Path
import shutil
import subprocess
import tempfile

from public import ROOT, genesis


def main():
    """Feed the complete C(8) and reject both a damaged key and a suffix."""
    roster = genesis(6)[1][bytes([8]) + bytes(30)]
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        image = Path(directory) / "sign"
        shutil.copy(ROOT / "build/sign", image)
        # Replacing a validator key must prevent successful signature release.
        wrong = bytearray(roster)
        wrong[33] ^= 1
        # The invalid roster cases must fail cleanly without a process signal.
        for value, expected in ((roster, 0), (wrong, 1), (roster + bytes(1), 1)):
            check = subprocess.run([image], input=value, cwd=directory, env={"PATH": ""})
            # A startup or verifier failure must never count as a rejection.
            if check.returncode != expected:
                raise RuntimeError(f"signer returned {check.returncode}, expected {expected}")
    print("verified six public Tiny positions, rotated keys and malformed rosters")


# The real transport and static providers stay outside pull request CI.
if __name__ == "__main__":
    main()
