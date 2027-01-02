# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Drive native history through externally authenticated cold reopens."""

import ctypes as c
from pathlib import Path

import ballots
from fixture_runner import build_library, workspace
from fork_archive import identity, imports, journal
from history_model import history
from race import compete
from resident import Owner, bind, require
from restart import read_native_stopped

LIMITS = 131072, 256, 131072
Cycle = c.CFUNCTYPE(c.c_bool, c.c_uint8)


def exercise(level="-O3"):
    """Match the entire file and every durable record at each handoff."""
    with workspace() as tmp:
        out = Path(tmp)
        image = build_library(out, Path(__file__).with_name("history.xlls"),
                              ["-I", "rx-storage-tests=verification/storage"], level=level)
        lib = bind(image)
        lib.rx_history.argtypes = [c.c_void_p, Cycle]
        lib.rx_history.restype = c.c_bool
        root = out / "history"
        root.mkdir()
        store_id = identity()
        owner = Owner(lib, root)
        owner.open(journal(store_id, [])[0], create=True, identity=store_id, limits=LIMITS)
        prefixes = list(history())
        failures = []
        completed = 0

        @Cycle
        def cycle(mode):
            """Capture callback errors for propagation outside the native stack."""
            nonlocal completed
            # Check this prefix before releasing the next lease to the fixture.
            try:
                txs = prefixes[completed]
                prior = len(prefixes[completed - 1]) if completed else 0
                expected = 1 if completed in (1, 7) else 2 if completed == len(prefixes) - 1 else 0
                require(mode == expected, ("checkpoint", completed, mode))
                head, rows, log = journal(store_id, txs)
                live = journal(store_id, txs[:-1])[0] if mode == 1 else head
                require(lib.state(owner.p, live, sum(map(len, txs)), len(txs) - prior, mode == 1),
                        ("state", completed))
                # Neither a reader nor a signer may reuse an uncertain owner.
                if mode == 1:
                    require(not lib.begin(owner.p, False) and not lib.begin(owner.p, True), "fence")
                owner.close()
                require(read_native_stopped(root, store_id=store_id, trusted_tip=head) == rows, completed)
                require((root / "db/log").read_bytes() == log, ("physical history", completed))
                # The final snapshot must survive a complete release.
                if mode != 2:
                    owner.open(head, identity=store_id, limits=LIMITS)
                completed += 1
                return True
            # ctypes cannot propagate exceptions across this callback boundary.
            except BaseException as error:
                failures.append(error)
                return False

        ok = lib.rx_history(owner.p, cycle)
        # Report any host assertion before the enclosing native result.
        if failures:
            raise failures[0]
        require(ok and completed == len(prefixes), ("history", completed))
        left = imports(b"left")[1][1]
        compete(image, root, store_id, prefixes[-1], left, LIMITS)
        bridge = out / "ballots"
        bridge.mkdir()
        deliveries = build_library(bridge, Path(__file__).with_name("ballots.xlls"), [], level=level)
        ballots.exercise(deliveries, root, store_id, prefixes[-1], left, LIMITS)
        print(level, "native history, votes and signed ballots passed")


# Keep cold history checks independent of other test drivers.
if __name__ == "__main__":
    exercise()
