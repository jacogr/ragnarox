# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check exclusive ownership and fail-closed restart in disposable directories."""

import argparse
from contextlib import closing, contextmanager
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def require(ok, message):
    """Report the specific lifecycle failure even under optimized Python."""
    # Do not let unexpected success escape a negative test.
    if not ok:
        raise RuntimeError(message)


def once(command, status):
    """Bound even a second writer that incorrectly enters the event loop."""
    result = subprocess.run(command, capture_output=True, timeout=5,
                            cwd=command[0].parent, env={"PATH": ""})
    require(result.returncode == status and not result.stdout, (command, result))


@contextmanager
def running(command, stop):
    """Wait for validated readiness, then require a clean signal-driven stop."""
    with subprocess.Popen(command, bufsize=0, stdout=subprocess.PIPE, cwd=command[0].parent,
                          env={"PATH": ""}) as child:
        # Keep a process handle even when a test inside the context fails.
        try:
            require(select.select([child.stdout], [], [], 5)[0], "no ready line")
            require(child.stdout.readline() == b"ready\n", "failed startup")
            yield child
            child.send_signal(stop)
            require(child.wait(timeout=5) == 0, "unclean stop")
        # Never leave a failed fixture running.
        finally:
            # Release the temporary directory only after process exit.
            if child.poll() is None:
                child.kill()


def rejected(command):
    """Compare every directory entry and file byte across failed recovery."""
    directory = command[2]

    def contents():
        """Include SQLite journals and any unexpected sibling files."""
        return {p.name: p.read_bytes() for p in directory.iterdir()}

    before = contents()
    once(command, 1)
    require(contents() == before, ("failed startup changed data", command))


def check(binary, configs, path):
    """Compare every initial row and independently damage each archive component."""
    import sqlite3

    own, other = (configs / f"{i}.rxn" for i in (0, 1))
    db = path / "node.sqlite"
    init = [binary, "init", path, own]
    run = [binary, "run", path, own]
    rejected(run)
    require(not db.exists(), "run created database")
    bad = path / "bad.rxn"
    raw = own.read_bytes()
    # Corrupt profile, index, state, checksum and both length boundaries.
    for body in (b"BAD!" + raw[4:], raw[:4] + b"\x06" + raw[5:], raw[:-1],
                 raw[:400] + bytes([raw[400] ^ 1]) + raw[401:], raw + b"\0", bytes(65537)):
        bad.write_bytes(body)
        once(init[:-1] + [bad], 1)
        require(not db.exists(), "invalid configuration created archive")
    once(init, 0)
    once(init, 1)
    rejected(run[:-1] + [other])
    # A rejected second writer must leave the live process untouched.
    with running(run, signal.SIGTERM) as owner:
        once(run, 1)
        once(init, 1)
        require(owner.poll() is None, "lost original writer")
    # A clean restart can also be interrupted from the terminal.
    with running(run, signal.SIGINT):
        pass
    with closing(sqlite3.connect(db)) as conn:
        rows = dict(conn.execute("SELECT k,v FROM rx"))
    expected = raw[5:]
    require(rows[b"B" + expected[12:44]] == expected, "genesis changed")
    require(len(rows) == 6, "unexpected genesis row count")
    damaged = path / "damaged"
    damaged.mkdir(mode=0o700)
    copy = damaged / db.name
    # Delete one row at a time, retaining all other data.
    for key in rows:
        shutil.copyfile(db, copy)
        with closing(sqlite3.connect(copy)) as conn:
            conn.execute("DELETE FROM rx WHERE k=?", (key,))
            conn.commit()
        rejected([binary, "run", damaged, own])
    copy.write_bytes(b"")
    rejected([binary, "run", damaged, own])
    require(copy.stat().st_size == 0, "truncated database was initialized")
    # A legitimate SQLite header alone is insufficient to identify an archive.
    with closing(sqlite3.connect(copy)) as conn:
        conn.execute("VACUUM")
    empty = copy.read_bytes()
    require(empty.startswith(b"SQLite format 3\0"), "missing test header")
    rejected([binary, "run", damaged, own])
    require(copy.read_bytes() == empty, "run changed schema-empty database")
    print("genesis, binding, writer exclusion, two stops and six missing rows passed")


def main():
    """Run only against fresh throwaway databases under the assigned build tree."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        runtime = Path(directory)
        binary = runtime / "ragnarox"
        shutil.copy(options.binary, binary)
        # Supply only the two public inputs needed to exercise identity binding.
        for name in ("0.rxn", "1.rxn"):
            shutil.copyfile(options.configs / name, runtime / name)
        data = runtime / "data"
        data.mkdir(mode=0o700)
        check(binary, runtime, data)


# No child process is started by imports.
if __name__ == "__main__":
    main()
