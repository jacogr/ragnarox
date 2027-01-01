# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compare precommit refusal and durable reservations against ordinary full replay."""

import ctypes as c
from pathlib import Path
import tempfile

from retained import ROOT, Voter, jump, require, signed
from response import rows
from timing import build


def reopen(v):
    """Use a fresh native coordinator over the same signed history."""
    image = v.lib
    scratch = (c.c_uint64 * ((image.rx_clock_size() + 7) // 8))()
    require(image.rx_support_open(v.obj, scratch), "restore")
    return scratch


def exercise(image, path, count, window):
    """Compare every possible support count, including the local prevote."""
    v = Voter(image, path)
    # With no local vote the owner must still enter ordinary phase one.
    if count:
        v.begin(2)
        v.record()
        v.release()
        v.send(signed(2))
    # Duplicate delivery cannot make a quorum.
    for voter in [0, 1, 3, 4, 5][:max(0, count - 1)]:
        v.send(signed(voter))
        v.send(signed(voter))
    f = reopen(v)
    tick = image.rx_support_tick
    require(tick(f, 500, True) == 4, "pending")
    # Phase one has a shorter deadline and cannot use the shortcut.
    if count:
        require(tick(f, 699, False) == 2, "early precommit")
    result = tick(f, 800, False)
    expected = 1 if count == 0 or count >= 5 else (3 if window else 2)
    require(result == expected, (count, result, expected))
    # Fresh evidence after repeated refusals must reach the signer.
    if 0 < count < 5:
        require(tick(f, 900, False) == expected, "repeat")
        require(image.rx_support_fault(f, 1000, True) == -1, "short ballot space")
        require(image.rx_support_fault(f, 1100, False) == 2, "short reservation space")
        require(tick(f, 1200, False) == expected, "recovered read")
        # A newly authenticated fifth identity makes precommit possible.
        for voter in [0, 1, 3, 4][count - 1:]:
            v.send(signed(voter))
        require(tick(f, 1300, False) == 1, "new quorum")
    v.close()
    return rows(path)


def changed(image, path, window, election):
    """Reopen with an equivocation, then supply a new target and enough voters."""
    v = Voter(image, path)
    # The change remaps the local signing key from voter two to voter one.
    if election:
        jump(v, 2, 1)
        # Both signed phases close the original set at the change block.
        for i in (0, 1, 3, 4, 5):
            # Pair this signer's prevote and precommit on the change block.
            for phase in (1, 2):
                v.send(signed(i, phase, 3))
        v.delayed(2)
        v.status(3, 1, 1)
    target = 3 + election
    local = 2 - election
    v.begin(local, target=target, election=election)
    v.record()
    v.release()
    v.send(signed(local, target=target, election=election))
    v.send(signed(0, target=target, election=election))
    v.send(signed(0, target=target, election=election, alternate=True))
    v = v.reopen()
    f = reopen(v)
    tick = image.rx_support_tick
    require(tick(f, 800, False) == (3 if window else 2), "equivocation")
    # Five wires include two from one voter. The conservative bound must defer to replay.
    for i in (3, 4):
        v.send(signed(i, target=target, election=election))
    require(tick(f, 900, False) == 2, "possible quorum")
    v.send(signed(5, target=target, election=election))
    require(tick(f, 1000, False) == 1, "equivocation plus four")
    v.close()
    return rows(path)


def main():
    """Require identical durable records across both implementations."""
    # Repeat every branch at both optimization levels.
    for level in ("-O0", "-O3"):
        expected = []
        # The control has the original tick behavior and no release window.
        for window in (False, True):
            with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
                out = Path(directory)
                image = build(out, level, window=window)
                ptr, size = c.c_void_p, c.c_uint64
                image.rx_support_open.argtypes = [ptr, ptr]
                image.rx_support_open.restype = c.c_bool
                image.rx_support_tick.argtypes = [ptr, size, c.c_bool]
                image.rx_support_tick.restype = c.c_int64
                image.rx_support_fault.argtypes = [ptr, size, c.c_bool]
                image.rx_support_fault.restype = c.c_int64
                results = [exercise(image, out / str(n), n, window) for n in range(7)]
                results.extend(changed(image, out / f"set{e}", window, e) for e in (0, 1))
                # Compare the exact signer intents and all durable evidence.
                if window:
                    require(results == expected, "durable mismatch")
                expected = results
        print(level, "support controls passed", flush=True)


# Imports do not create signer fixtures.
if __name__ == "__main__":
    main()
