# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the optional native storage dependency outside the pinned source."""

from hashlib import sha3_256
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "verification"))
from native_target import targets

MODULE = "vendor/sqlite"
SOURCE = ROOT / MODULE
OUT = ROOT / "build/storage"
PIN = "65ceee7c97b1ec3db2c2e76a78f3c254abc1d473"
# Published SQLite 3.55.0 identifiers, https://sqlite.org/releaselog/3_55_0.html
SOURCE_ID = "2026-12-07 14:18:39 c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985"
AMALGAMATION = "0ec0baba5c3f7d2a1b50193495f90d4336bf218d7d10ee29af0c7dedf16d3156"


def git(path, *args):
    """Read a single local git fact without changing checkout state."""
    return subprocess.check_output(["git", *args], cwd=path, text=True).strip()


def checkout():
    """Initialize an empty module only. Never move an existing checkout."""
    entry = git(ROOT, "ls-files", "--stage", "--", MODULE)
    # Check before any operation that might fetch from the network.
    if entry != f"160000 {PIN} 0\t{MODULE}":
        raise RuntimeError("expected the pinned SQLite gitlink")
    # Refuse path redirection or an unrelated working tree.
    if SOURCE.is_symlink() or SOURCE.parent.is_symlink():
        raise RuntimeError("expected an ordinary vendor/sqlite directory")
    # A missing or completely empty submodule has no user changes to overwrite.
    if not SOURCE.exists() or not any(SOURCE.iterdir()):
        subprocess.run(["git", "submodule", "update", "--init", "--checkout", "--depth", "1",
                        "--", MODULE], cwd=ROOT, check=True)
    # A populated unrelated directory is never a checkout candidate.
    if not (SOURCE / ".git").exists() or Path(git(SOURCE, "rev-parse", "--show-toplevel")) != SOURCE:
        raise RuntimeError("unexpected contents at vendor/sqlite")
    # Never reset branches or update a different detached checkout.
    if git(SOURCE, "rev-parse", "HEAD") != PIN or git(SOURCE, "branch", "--show-current"):
        raise RuntimeError(f"expected a detached SQLite checkout at {PIN}")
    # Generated files must stay in the separate build directory.
    if git(SOURCE, "status", "--porcelain", "--untracked-files=all", "--ignored"):
        raise RuntimeError("SQLite source contains local changes")


def build():
    """Check release provenance and publish a single host object on success."""
    checkout()
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        subprocess.run([SOURCE / "configure", "--disable-tcl", "--disable-shared"], cwd=work, check=True)
        subprocess.run(["make", "sqlite3.c", "sqlite3.h"], cwd=work, check=True)
        header = (work / "sqlite3.h").read_text()
        # The Fossil source ID identifies the upstream release independent of Git.
        if f'"{SOURCE_ID}"' not in header:
            raise RuntimeError("wrong SQLite source ID")
        # Require byte-for-byte agreement with the published amalgamation.
        if sha3_256((work / "sqlite3.c").read_bytes()).hexdigest() != AMALGAMATION:
            raise RuntimeError("unexpected SQLite amalgamation")
        cpu, _ = targets(platform.machine())
        print("SQLite host object flags", "-O3", *cpu, flush=True)
        subprocess.run(["cc", "-O3", *cpu, "-fPIC", "-DSQLITE_OMIT_LOAD_EXTENSION",
                        "-c", "sqlite3.c", "-o", "sqlite3.o"], cwd=work, check=True)
        (work / "sqlite3.o").replace(OUT / "sqlite3.o")
        print(f"SQLite 3.55.0 {PIN}: {OUT / 'sqlite3.o'}")


# Keep imports free of checkout and build side effects.
if __name__ == "__main__":
    build()
