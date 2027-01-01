#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise a disposable selector with an independent parent-process witness."""

import argparse
from contextlib import contextmanager, ExitStack
import ctypes as c
import fcntl
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

import generation_copy as copy
import reader_drain as drain
from incremental import BUILD, digest, require
from prefix import build, flip, le
from prefix_pair import attempt, directory, expected, locked, prepare


def native(lib):
    """Reuse the actual guard, copy, retention and catalog operations."""
    ptr = c.c_void_p
    lib.rx_drained.argtypes = [ptr]
    lib.rx_drained.restype = ptr
    lib.rx_successor.argtypes = [ptr, ptr, ptr]
    lib.rx_select.argtypes = [c.c_int, ptr, ptr, ptr, c.c_int]
    lib.rx_selection_sync.argtypes = [c.c_int, c.c_int]
    lib.rx_successor.restype = lib.rx_select.restype = lib.rx_selection_sync.restype = c.c_bool
    return drain.native(copy.native(lib))


def selection(epoch, side, evidence, previous=bytes(32)):
    """Seal the epoch, selected side, frozen evidence and predecessor digest."""
    raw = b"RXS1" + le(epoch) + bytes([side]) + evidence + previous
    return raw + digest(raw)


def successor(prior):
    """Switch sides by advancing the epoch even for rollback."""
    return selection(int.from_bytes(prior[4:12], "little") + 1, prior[12] ^ 1, prior[13:45], digest(prior))


class Witness:
    """Independent, process-local authority surviving only worker exits."""

    def __init__(self, floor):
        """Start with an externally acknowledged exact selector."""
        self.floor = floor
        self.pending = self.closing = None
        self.available = True

    def request(self, event, prior, target):
        """Compare every request under the coordinator gate against current authority."""
        pair = prior, target
        # The worker may never reconstruct a lost witness from disk.
        if not self.available:
            return "deny"
        # A simulated writer receives no admission during either uncertain phase.
        if event == "admit":
            return "yes" if self.floor == prior and not self.pending and not self.closing else "deny"
        # Only the exact registered transition can repair an uncertain release.
        if self.closing:
            return "acknowledged" if event == "observe" and pair == self.closing else "deny"
        # A completed response may be lost even after all descriptors closed.
        if self.floor == target and not self.pending:
            return "acknowledged" if event == "observe" else "deny"
        # Compare the full predecessor, including the epoch on A to B to A.
        if self.floor != prior or target != successor(prior) or self.pending not in (None, pair):
            return "deny"
        # Distinguish an ordinary start from recovery of registered intent.
        if event == "observe":
            return "pending" if self.pending else "start"
        # Accept exactly one outstanding transition.
        if event == "register" and not self.pending:
            self.pending = pair
            return "yes"
        # A worker cannot clear uncertainty by reporting only a visible rename.
        if event == "advance" and self.pending == pair:
            self.floor, self.pending, self.closing = target, None, pair
            return "yes"
        return "deny"


def rpc(event):
    """Ask the separate parent for a fresh decision after taking the gate."""
    print(event, flush=True)
    reply = input()
    require(reply != "deny", "witness refusal")
    return reply


def cut(stop, point):
    """Terminate with no unwind at a deterministic transition boundary."""
    # The native replacement supplies the intervening four cuts.
    if stop == point:
        os._exit(77)


def evidence(case, mapping, policies, experiment):
    """Commit both complete owner pairs, signed manifest and exact policy decisions."""
    case.check_mapping(mapping)
    return digest(experiment + mapping + b"".join(case.old.entries)
                  + b"".join(snapshot + bytes(flags) for snapshot, flags in policies))


def validate(lib, case, guards, data):
    """Recheck the frozen pair only after both drains and both gates are held."""
    policies = []
    # Check every signed fork, archive plan and receipt under the actual gates.
    for i, h in enumerate((case.old, case.new)):
        gate = lib.rx_drained(guards[i])
        require(gate and drain.identity(lib.rx_guard_fd(guards[i])) == data["stores"][i]["log"], "lost drain")
        require(tree_seal(h.directory) == data["trees"][i], "changed store")
        policy = case.inspect(lib, h, gate, True)
        require(policy[0] == bytes.fromhex(data["snapshots"][i]), "changed policy")
        policies.append(policy)
    return evidence(case, bytes.fromhex(data["mapping"]), policies, bytes.fromhex(data["experiment"]))


def tree_seal(root):
    """Bind all source identities, membership and bytes in a fixed order."""
    return digest(repr(copy.inventory(root)).encode()).hex()


def observed(root, fd, lib):
    """Repeat barriers and read exactly one selector under the stable gate."""
    with (root / "selection").open("rb+") as file:
        drain.identity(file.fileno())
        require(lib.rx_selection_sync(file.fileno(), fd), "selector barrier")
        raw = file.read(110)
        require(len(raw) == 109, "selector length")
        return raw


def transition(lib, root, fd, guards, prior, target, binding, stop):
    """Reconcile only an exact predecessor or successor under an external witness."""
    require(len(prior) == len(target) == 109 and lib.rx_successor(prior, target, binding), "invalid transition")
    mode = rpc("observe")
    disk = observed(root, fd, lib)
    # A new intent may only start from an acknowledged predecessor.
    if mode == "start":
        require(disk == prior, "wrong predecessor")
        cut(stop, 1)
        require(rpc("register") == "yes", "intent")
        cut(stop, 2)
    # A lost response cannot authorize reversing a stale selector.
    if mode == "acknowledged":
        require(disk == target, "stale disk")
        return
    require(disk in (prior, target), "unrelated disk")
    # Repeat only the missing publication. Native cuts 1 through 4 map to 3 through 6.
    if disk == prior:
        require(lib.rx_select(fd, guards[0], guards[1], target, stop - 2), "publication")
    require(observed(root, fd, lib) == target, "unverified publication")
    cut(stop, 7)
    require(rpc("advance") == "yes", "advance")
    cut(stop, 8)


def worker(library, root):
    """A fresh worker never receives the external witness state or a real permit."""
    lib = native(c.CDLL(library))
    data = json.loads(input())
    prior, target = (bytes.fromhex(data[k]) for k in ("prior", "target"))
    stop = data["stop"]
    case = copy.Case(root / "a", root / "b", bytes.fromhex(data["instance"]), "fork", None)
    coord = root / data["coord"]
    with (coord / "gate").open("rb+") as gate, directory(coord) as fd, ExitStack() as stack:
        fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(drain.identity(gate.fileno()) == data["gate"], "gate substitution")
        guards = {}
        stores = (case.old, case.new)
        # Both directions use the same canonical per-instance acquisition order.
        for i in sorted(range(2), key=lambda j: stores[j].identity):
            guards[i] = drain.acquire(lib, stores[i].directory, data["stores"][i], drain=True)
            stack.callback(drain.close, lib, guards[i])
        binding = validate(lib, case, guards, data)
        require(binding == prior[13:45], "changed binding")
        # Simulated admission holds the gate continuously through the operation.
        if not target:
            require(observed(coord, fd, lib) == prior and rpc("admit") == "yes", "admission")
            require(rpc("held") == "release", "release")
        # Run selection changes only on a distinct transition request.
        else:
            transition(lib, coord, fd, guards, prior, target, binding, stop)
    # Signal simulated writer release only after all handles have closed.
    if not target:
        print("closed", flush=True)
        return
    # Model a reported close failure after all real releases. Withhold completion.
    if stop == 9:
        print("uncertain", flush=True)
        return
    cut(stop, 10)
    print("released", flush=True)


def run(lib, root, data, witness, prior, target=b"", stop=0, refusal=None, race=None):
    """Drive one worker with pipe barriers and an independent external floor."""
    cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root]
    payload = dict(data, prior=prior.hex(), target=target.hex(), stop=stop)
    with copy.unchanged(root / "a"), copy.unchanged(root / "b"):
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as job:
            # Always reap this worker even if an unexpected event fails the test.
            try:
                drain.signal(job, json.dumps(payload))
                result = ""
                # A blocked test fails on timeout without inferring any lock outcome.
                while True:
                    require(select.select([job.stdout], [], [], 30)[0], "worker timeout")
                    event = job.stdout.readline().strip()
                    # Abrupt exits must have the single designated status.
                    if not event:
                        break
                    # Terminal events carry no further requests.
                    if event.startswith("refused ") or event in ("released", "uncertain", "closed"):
                        result = event
                        break
                    # Start a competing worker while the first still owns the gate.
                    if race and event in ("held", "register"):
                        race()
                    reply = "release" if event == "held" else witness.request(event, prior, target)
                    drain.signal(job, reply)
                status = job.wait(timeout=30)
            # Do not strand workers with the gate held.
            finally:
                # Only this private blocked worker may need cleanup.
                if job.poll() is None:
                    job.kill()
                    job.wait()
    # A specific refusal cannot be satisfied by an unrelated exception.
    if refusal:
        require(status == 0 and result == "refused " + refusal, (status, result, refusal))
    # No final acknowledgment follows a close uncertainty.
    elif stop == 9:
        require(status == 0 and result == "uncertain" and witness.closing == (prior, target), "close uncertainty")
    # Only requested process deaths count as interruption coverage.
    elif stop:
        require(status == 77 and not result, ("cut", stop, status, result))
    # Confirm a successful release after the whole worker lifetime.
    elif target:
        require(status == 0 and result == "released" and witness.floor == target, ("transition", status, result))
        require(witness.closing in (None, (prior, target)), "unrelated completion")
        witness.closing = None
    # A simulated writer has no durable result.
    else:
        require(status == 0 and result == "closed", ("writer", status, result))


@contextmanager
def coordinator(root, data, prior):
    """Use a separate disposable selector for each cut, never rewrite a test floor."""
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        coord = Path(tmp)
        (coord / "selection").write_bytes(prior)
        with (coord / "gate").open("xb+") as gate:
            yield dict(data, coord=coord.name, gate=drain.identity(gate.fileno())), Witness(prior)


def interrupted(lib, root, data, prior):
    """Check every phase in both directions with fresh coordinator state."""
    target = successor(prior)
    # Exercise intent, staging, rename, barriers, witness and close boundaries.
    for stop in range(1, 11):
        with coordinator(root, data, prior) as (request, witness):
            run(lib, root, request, witness, prior, target, stop)
            path = root / request["coord"] / "selection"
            visible = target if stop >= 5 else prior
            require(path.read_bytes() == visible, ("wrong visible selector", stop))
            require(witness.floor == (target if stop >= 8 else prior), "wrong external floor")
            require(witness.pending == ((prior, target) if 2 <= stop < 8 else None), "pending intent")
            require(witness.closing == ((prior, target) if stop >= 8 else None), "release status")
            # Pending publication and uncertain close both fence simulated writers.
            if stop >= 2:
                run(lib, root, request, witness, visible, refusal="witness refusal")
            inode = path.stat().st_ino
            run(lib, root, request, witness, prior, target)
            require(path.read_bytes() == target and witness.floor == target, "retry mismatch")
            # A renamed successor may be confirmed but never published twice.
            if stop >= 5:
                require(path.stat().st_ino == inode, "duplicate publication")
            run(lib, root, request, witness, target)


def controls(lib, root, data, initial):
    """Exercise reader holds, competing writers, lost replies and stale A to B to A retries."""
    second = successor(initial)
    third = successor(second)
    with coordinator(root, data, initial) as (request, witness):
        path = root / request["coord"] / "selection"

        def compete():
            """Neither a writer nor a selector can overlap the active operation."""
            run(lib, root, request, witness, initial, refusal="busy")
            run(lib, root, request, witness, initial, second, refusal="busy")

        run(lib, root, request, witness, initial, race=compete)
        # Keep each side pinned independently across the transition attempt.
        for i, name in enumerate(("a", "b")):
            guard = drain.acquire(lib, root / name, data["stores"][i])
            drain.view(lib, guard, data["stores"][i])
            run(lib, root, request, witness, initial, second, refusal="drain")
            require(lib.rx_guard_end(guard), "reader end")
            duplicate = os.dup(lib.rx_guard_fd(guard))
            drain.close(lib, guard)
            # A duplicate keeps the same open description live.
            try:
                run(lib, root, request, witness, initial, second, refusal="drain")
            # Always release the last reader reference.
            finally:
                os.close(duplicate)
        witness.available = False
        run(lib, root, request, witness, initial, second, refusal="witness refusal")
        witness.available = True
        run(lib, root, dict(request, gate=[-1, -1]), witness, initial, second, refusal="gate substitution")
        run(lib, root, dict(request, mapping=flip(bytes.fromhex(data["mapping"]), -1).hex()),
            witness, initial, second, refusal="wrong copy mapping")
        run(lib, root, dict(request, experiment=bytes(32).hex()), witness, initial, second, refusal="changed binding")
        # Clearing a known hold bit after freezing cannot authorize a transition.
        snapshots = data["snapshots"].copy()
        snapshots[1] = flip(bytes.fromhex(snapshots[1]), 97 + 44).hex()
        run(lib, root, dict(request, snapshots=snapshots), witness, initial, second, refusal="changed policy")
        # Reject changed manifests, missing evidence and uncertain descriptor membership.
        for key in ("history", "ack", "store"):
            changed = dict(data["stores"][1])
            changed[key] = flip(bytes.fromhex(changed[key]), -1 if key != "store" else 0).hex()
            run(lib, root, dict(request, stores=[data["stores"][0], changed]), witness,
                initial, second, refusal="drain")
        require(path.read_bytes() == initial and witness.floor == initial and not witness.pending, "changed floor")
        run(lib, root, request, witness, initial, second, race=compete)
        run(lib, root, request, witness, initial, second)
        run(lib, root, request, witness, second)
        # A stale rollback with different evidence must preserve the newer floor.
        run(lib, root, dict(request, snapshots=snapshots), witness, second, third, refusal="changed policy")
        require(path.read_bytes() == second and witness.floor == second, "rollback despite unknown hold")
        run(lib, root, request, witness, second, third)
        run(lib, root, request, witness, third)
        run(lib, root, request, witness, initial, second, refusal="witness refusal")
        run(lib, root, request, witness, initial, refusal="admission")
        run(lib, root, request, witness, third, second, refusal="invalid transition")
        require(path.read_bytes() == third and witness.floor == third, "ABA reversal")
    # A stale disk cannot be repaired by reinstalling an old selection.
    with coordinator(root, data, initial) as (request, witness):
        witness.floor = second
        run(lib, root, request, witness, initial, second, refusal="stale disk")
    # Even a well-formed same-side selector cannot skip an epoch or wrap at exhaustion.
    for invalid in (selection(1, 0, initial[13:45], digest(initial)), flip(second, -1)):
        require(not lib.rx_successor(initial, invalid, initial[13:45]), "invalid successor")
    last = selection(2**64 - 1, 0, initial[13:45])
    wrapped = selection(0, 1, initial[13:45], digest(last))
    require(not lib.rx_successor(last, wrapped, initial[13:45]), "epoch wrap")


def exercise(lib, root):
    """Create and pin two independent stopped generations and a frozen external manifest."""
    source, target = root / "a", root / "b"
    source.mkdir()
    target.mkdir()
    instance = os.urandom(32)
    case = copy.Case(source, target, instance, "fork", None)
    selected = prepare(lib, case.old, case.records, case.cut)
    earlier = expected(case.old, case.cut, 0)[1]
    with attempt(lib, source, selected, earlier, publish=True) as (_, catalog, ack):
        require((catalog, ack) == expected(case.old, case.n, 1), "source publication")
    mapping = case.copy(lib)
    with ExitStack() as references:
        policies, stores, trees = [], [], []
        # Keep independent inode anchors live through all crashes and retries.
        for h in (case.old, case.new):
            with locked(lib, h.directory) as gate:
                policies.append(case.inspect(lib, h, gate, True))
            lock = references.enter_context((h.directory / "db/lock").open("rb"))
            log = references.enter_context((h.directory / "db/log").open("rb"))
            stores.append(dict(store=h.identity.hex(), ack=expected(h, case.n, 1)[1].hex(),
                               history=b"".join(h.entries).hex(), first=case.records[0].hex(),
                               gate=drain.identity(lock.fileno()), log=drain.identity(log.fileno()), closed_group=True))
            trees.append(tree_seal(h.directory))
        experiment = os.urandom(32)
        initial = selection(0, 0, evidence(case, mapping, policies, experiment))
        data = dict(instance=instance.hex(), mapping=mapping.hex(), experiment=experiment.hex(),
                    stores=stores, trees=trees, snapshots=[policy[0].hex() for policy in policies])
        controls(lib, root, data, initial)
        interrupted(lib, root, data, initial)
        interrupted(lib, root, data, successor(initial))
        # Verify the original stores and independent receipts after every scenario.
        for i, h in enumerate((case.old, case.new)):
            require(tree_seal(h.directory) == trees[i], "original changed")
            with locked(lib, h.directory) as gate:
                require(case.inspect(lib, h, gate, True) == policies[i], "policy changed")


def main():
    """Limit this experiment to the five-row local fixture and its cooperating workers."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--worker", nargs=2)
    args = parser.parse_args()
    # Workers operate only on the experiment's two immutable fixture directories.
    if args.worker:
        # Distinguish an intentional refusal from an unexpected worker crash.
        try:
            worker(args.worker[0], Path(args.worker[1]))
        # A conflicting coordinator must never be treated as an admitted writer.
        except BlockingIOError:
            print("refused busy", flush=True)
        # Expected verification failures are identified precisely by the parent.
        except ValueError as error:
            reason = "drain" if error.args == (("guard result", True, False),) else str(error)
            print("refused " + reason, flush=True)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = native(build(root, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        exercise(lib, root)
    print("verified offline handoff and rollback", os.uname().sysname, os.uname().machine, "-O" + args.level)


# This probe never issues a real permit or starts a node.
if __name__ == "__main__":
    main()
