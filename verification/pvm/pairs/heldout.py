# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Stage all upstream RV64 tests as an independent validation set."""

import hashlib
from pathlib import Path

REVISION = "acff91f0df4494b576471feb0c031066ab7406df"
DIGEST = "763bf07a0ec19eaa561202cc26bd1c53ce7bcf9d503c433e589bf0809d5c733c"


def prepare(folder, cargo, revision):
    """Bind the full sorted suite by relative name and raw ELF digest."""
    # Reject a different linker or input checkout.
    if revision != REVISION:
        raise ValueError("unexpected PolkaVM revision")
    root, = (cargo / "git/checkouts").glob(f"polkavm-*/{revision[:7]}*")
    files = sorted((root / "guest-programs/riscv-tests/output").glob("rv64*/*.elf"))
    entries = [(p.parent.name, p.name, p.read_bytes()) for p in files]
    manifest = b"".join(f"{group}/{name}\0".encode() + hashlib.sha256(data).digest()
                        for group, name, data in entries)
    # Prevent silent drift in either membership or contents.
    if len(entries) != 106 or hashlib.sha256(manifest).hexdigest() != DIGEST:
        raise ValueError("unexpected RV64 test corpus")
    dest = folder / "heldout"
    dest.mkdir(parents=True, exist_ok=True)
    names = []
    # Prefix filenames by suite to avoid collisions.
    for group, name, data in entries:
        case = f"{group}-{Path(name).stem}"
        (dest / f"{case}.elf").write_bytes(data)
        names.append(case)
    (dest / "names.txt").write_text("".join(f"{case}\n" for case in names))
    return names
