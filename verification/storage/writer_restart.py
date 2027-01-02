#!/usr/bin/env python3
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check one bounded RXD1 append after non-genesis restart on private stopped stores."""

import argparse
import ctypes as c
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from growth import capture, combine
from incremental import BUILD, FULL, PROFILE, PathBuffer, native_bridge, plan, require
from incremental_faults import check, fixture
from prefix import History, flip
from prefix_pair import attempt, bind, directory, expected, locked


def bind_restart(lib):
    """Match the native one-shot call to its bounded host buffers."""
    ptr, size, integer = c.c_void_p, c.c_uint64, c.c_int
    lib.rx_sizes.argtypes = [ptr]
    lib.rx_sizes.restype = None
    lib.rx_restart.argtypes = [integer, integer, ptr, ptr, ptr, ptr, size, ptr, size, ptr, ptr, size,
                               ptr, size, ptr, size, ptr, size, ptr, size, integer, ptr]
    lib.rx_restart.restype = c.c_bool
    return bind(lib)


def inputs(h, count):
    """Return only independent commitments and the maximum replay transaction."""
    return (h.identity, h.tips[count], b"".join(h.entries[:count]),
            max(v.size for v in h.versions[:count]) + 49)


def intent(h, records, count, slot):
    """Deliver the old acknowledgment and one independently accepted successor."""
    identity, tip, history, capacity = inputs(h, count)
    v = h.versions[count - 1]
    require(len(v.path) > 1, "successor must extend a checkpoint path")
    path = sum(h.versions[i].size for i in v.path[:-1])
    edits = max(h.versions[i].edits for i in v.path)
    return dict(identity=identity, ack=expected(h, count - 1, slot)[1], tip=tip, history=history,
                record=records[count - 1], capacity=capacity, path=path, cells=65536, edits=edits,
                space=217 + 177 * count)


def append(lib, root, data, stop=0, refuse=False):
    """Run without an inherited writer, resident log, oracle maps or catalog pin."""
    identity, ack, tip = data["identity"], data["ack"], data["tip"]
    history, record = data["history"], data["record"]
    require(len(identity) == 97 and len(ack) == 282 and len(tip) == 213 and len(history) % 169 == 0,
            "invalid fixed-width intent")
    sizes = (c.c_uint64 * 5)()
    lib.rx_sizes(sizes)
    require(sizes[1] == 160 and sizes[2] == 56 and sizes[4] == 97, "native layout")
    space, capacity, length = data["space"], data["capacity"], data["path"]
    limit, maximum = data["cells"], data["edits"]
    require(0 <= space <= 217 + 177 * 1025 and 0 <= capacity <= 4194305 and 0 <= length <= 8388609,
            "oversize host allocation")
    require(0 <= limit <= 65537 and 0 <= maximum <= 4097, "oversize host arrays")
    cache, out = c.create_string_buffer(space), c.create_string_buffer(space)
    scratch, path = c.create_string_buffer(capacity), c.create_string_buffer(length)
    cells, edits = c.create_string_buffer(limit * sizes[1]), c.create_string_buffer(maximum * sizes[2])
    result = c.create_string_buffer(282)
    with directory(root) as parent, directory(root / "owner") as owner:
        ok = lib.rx_restart(parent, owner, identity, ack, tip, history, len(history) // 169,
                            record, len(record), cache, out, space, scratch, capacity, path, length,
                            cells, limit, edits, maximum, stop, result)
    # Refusals must leave the caller without a receipt.
    if refuse:
        require(not ok and not any(bytes(result)), "unexpected acknowledgment")
        return None
    require(ok, "append refused")
    return bytes(result)


def child(lib, root, data, stop=0):
    """Require the new process to acknowledge the exact result or die at its requested cut."""
    cmd = [sys.executable, "-B", __file__, "--worker", lib._name, root, str(stop)]
    payload = {k: v.hex() if isinstance(v, bytes) else v for k, v in data.items()}
    job = subprocess.run(cmd, input=json.dumps(payload).encode(), stdout=subprocess.PIPE)
    # An unplanned exception is never an acceptable interruption.
    if stop:
        require(job.returncode == 77 and not job.stdout, ("missed worker cut", stop, job.returncode))
        return None
    require(job.returncode == 0 and len(job.stdout) == 282, "missing worker acknowledgment")
    return job.stdout


def worker(library, root, stop):
    """Decode the fixture manifest only, then use a fresh lock and native image."""
    data = json.load(sys.stdin)
    # Only the independent owner fields and one candidate cross the process boundary.
    for name in ("identity", "ack", "tip", "history", "record"):
        data[name] = bytes.fromhex(data[name])
    result = append(bind_restart(c.CDLL(library)), Path(root), data, int(stop))
    sys.stdout.buffer.write(result)


def provision(lib, h, records, parents, profile, count):
    """Use the original writer to stop at a real acknowledged non-genesis fork."""
    root = h.directory
    (root / "owner").mkdir(mode=0o700)
    prior = History(root, h.versions[:count], records[:count], parents[:count], profile)
    prior.publish(lib, records[:count])
    with attempt(lib, root, inputs(h, count), bytes(282), bootstrap=True, publish=True) as (_, catalog, ack):
        require((catalog, ack) == expected(h, count, 0), "initial publication")
    require((root / "owner/receipt").read_bytes() == ack, "initial owner")


def verify(lib, root, h, count, owner_count, slot, check_version):
    """Verify every retained sibling through fresh admission and the independent oracle."""
    catalog, ack = expected(h, owner_count, slot)
    selected = root / "db" / ("rxv.b" if slot else "rxv.a")
    require((root / "db/tip").read_bytes() == h.tips[count], "unexpected disk tip")
    require((root / "owner/receipt").read_bytes() == ack and selected.read_bytes() == catalog, "mixed pair")
    with attempt(lib, root, inputs(h, count), ack) as (run, rebuilt, result):
        require(result == ack and rebuilt == expected(h, count, slot)[0], "wrong selected history")
        # Visit earlier siblings after the newest descendant.
        for i in reversed(range(count)):
            check_version(run, i)


def interrupted(lib, h, records, count, stops, check_version):
    """Exercise all old, partially published and committed outcomes from the same base."""
    data = intent(h, records, count, 0)
    old_end = int.from_bytes(data["ack"][114:122], "little")
    new_end = int.from_bytes(data["tip"][109:117], "little")
    require(new_end == old_end + 262 + len(data["record"]), "wrong mutation length")
    # Keep each crash independent of previous recovery and staging.
    for stop in stops:
        with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
            root = Path(tmp)
            shutil.copytree(h.directory / "db", root / "db")
            shutil.copytree(h.directory / "owner", root / "owner")
            child(lib, root, data, stop)
            length = {1: old_end + 213, 2: old_end + 214}.get(stop, new_end)
            log = root / "db/log"
            require(log.read_bytes() == h.log[:length], ("unexpected staging bytes", stop))
            visible = count if stop >= 7 else count - 1
            advanced = int(stop >= 15)
            verify(lib, root, h, visible, count - 1 + advanced, advanced, check_version)
            tip = root / "db/tip"
            owner = root / "owner/receipt"
            slot = root / "db/rxv.b"
            prior_tip, prior_owner = tip.stat().st_ino, owner.stat().st_ino
            prior_slot = slot.stat().st_ino if advanced else None
            result = child(lib, root, data)
            require(result == expected(h, count, 1)[1], "retry receipt")
            require(log.read_bytes() == h.log[:new_end], "duplicate append or wrong prefix")
            # A committed successor needs no second log or tip publication.
            if visible == count:
                require(tip.stat().st_ino == prior_tip, "rewritten tip")
            # Lost acknowledgments must leave both published files alone.
            if advanced:
                require((prior_owner, prior_slot) == (owner.stat().st_ino, slot.stat().st_ino), "rewritten pair")
            verify(lib, root, h, count, count, 1, check_version)


def refuse_controls(lib, h, records):
    """Refuse invalid inputs before any tail, tip or owner mutation."""
    root = h.directory
    data = intent(h, records, 4, 0)
    log, tip, owner = root / "db/log", root / "db/tip", root / "owner/receipt"
    old = log.read_bytes()
    staged = h.log[:len(old) + 71]
    log.write_bytes(staged)
    start = 3 * 169
    prior = data["history"][:start]
    last = data["history"][start:]
    # Include wrong sibling ancestry, duplicate keys and a checkpoint in place of a delta.
    cases = [dict(identity=flip(data["identity"], 0)), dict(ack=flip(data["ack"], -1)),
             dict(tip=flip(data["tip"], -1)), dict(record=flip(data["record"], -1)),
             dict(history=prior + data["history"][169:338]),
             dict(history=prior + last[:97] + h.versions[2].target[:32] + last[129:]),
             dict(history=prior + last[:96] + bytes(1) + last[97:]),
             dict(history=prior + flip(last, 32)), dict(history=prior + flip(last, 129)),
             dict(history=data["history"] + bytes(169 * 1021), space=217 + 177 * 1025),
             dict(cells=1), dict(cells=65537), dict(edits=0), dict(edits=4097),
             dict(space=data["space"] - 1), dict(capacity=data["capacity"] - 1),
             dict(path=data["path"] - 1), dict(path=8388609), dict(capacity=4194305)]
    # Failure cannot consume even known staging without a verified candidate.
    for change in cases:
        append(lib, root, {**data, **change}, refuse=True)
        require(log.read_bytes() == staged and tip.read_bytes() == h.tips[3]
                and owner.read_bytes() == data["ack"], "refusal mutated store")
    with locked(lib, root):
        append(lib, root, data, refuse=True)
    end = int.from_bytes(h.tips[4][109:117], "little")
    # Damage to sibling B is outside the requested parent A path.
    for bad in (old[:-1], flip(old, -1), flip(staged, -1), flip(h.log[:end], -1), h.log[:end + 1]):
        log.write_bytes(bad)
        append(lib, root, data, refuse=True)
        require(log.read_bytes() == bad, "damaged log truncated")
    log.write_bytes(old)
    # A missing receipt is never an invitation to provision a new owner.
    owner.unlink()
    append(lib, root, data, refuse=True)
    owner.write_bytes(data["ack"])
    tip.write_bytes(h.tips[2])
    append(lib, root, data, refuse=True)
    tip.write_bytes(h.tips[3])
    require(log.read_bytes() == old, "changed prior log")


def controls(lib, root):
    """Restart twice on opposite equal-root siblings, including both slot directions."""
    versions, records, states = fixture()
    parents = [bytes(32)] + [versions[v.path[-2]].target[:32] for v in versions[1:]]
    h = History(root, versions, records, parents, PROFILE)
    provision(lib, h, records, parents, PROFILE, 3)
    path = PathBuffer(lib, versions)

    def visit(run, i):
        """Compare every ordered synthetic leaf with the independent fork map."""
        check(path, run, i, states)

    refuse_controls(lib, h, records)
    interrupted(lib, h, records, 4, range(1, 18), visit)
    data = intent(h, records, 4, 0)
    catalog = root / "db/rxv.a"
    original = catalog.read_bytes()
    catalog.write_bytes(flip(original, -1))
    append(lib, root, data, refuse=True)
    require((root / "db/log").read_bytes() == h.log[:int.from_bytes(h.tips[3][109:117], "little")],
            "wrote through damaged catalog")
    catalog.unlink()
    # Force real replacement failures before and after the tip commits.
    for directory_name, visible in (("db", 3), ("owner", 4)):
        blocker = root / directory_name / "rxv.pending"
        blocker.mkdir()
        append(lib, root, data, refuse=True)
        blocker.rmdir()
        require((root / "db/log").read_bytes() == h.log[:int.from_bytes(h.tips[4][109:117], "little")],
                "unexpected partial publication")
        # Restore the missing cache after the first fallback for subsequent admission.
        if visible == 3:
            catalog.write_bytes(original)
        verify(lib, root, h, visible, 3, 0, visit)
    require(child(lib, root, data) == expected(h, 4, 1)[1], "first restart")
    verify(lib, root, h, 4, 4, 1, visit)
    # A committed retry must preserve even unfamiliar bytes after its exact end.
    log = root / "db/log"
    committed = log.read_bytes()
    log.write_bytes(committed + b"unknown")
    require(child(lib, root, data) == expected(h, 4, 1)[1], "committed retry")
    require(log.read_bytes() == committed + b"unknown", "committed retry trimmed staging")
    other = intent(h, records, 5, 1)
    append(lib, root, other, refuse=True)
    require(log.read_bytes() == committed + b"unknown", "next writer trimmed unknown staging")
    log.write_bytes(committed)
    child(lib, root, other, 17)
    append(lib, root, data, refuse=True)
    require(child(lib, root, other) == expected(h, 5, 0)[1], "second restart")
    require((root / "db/log").read_bytes() == h.log, "sibling append mismatch")
    verify(lib, root, h, 5, 5, 0, visit)


def accepted(lib, root, source, full):
    """Compare every recovered fork with the signed STF captures across publication."""
    families = json.loads((source / "records.json").read_text())
    groups = [(k, {k: v}) for k, v in families.items()] if full else [("tiny", families)]
    profile = FULL if full else PROFILE
    # Keep distinct Full genesis anchors in distinct stores.
    for name, group in groups:
        directory_path = root / name
        directory_path.mkdir()
        refs = combine(source, group, 4 if full else 10)
        count = len(refs)
        require(count == (5 if full else 79), "incomplete signed history")
        versions = plan(source, refs, 8, directory_path, capture)
        records = [(directory_path / str(i)).read_bytes() for i in range(count)]
        parents = [capture(source, i, ref)[0][:32] for i, ref in enumerate(refs)]
        h = History(directory_path, versions, records, parents, profile)
        provision(lib, h, records, parents, profile, count - 1)
        path = PathBuffer(lib, versions)

        def visit(run, i):
            """Compare ordered leaves, roots and the complete wire independently."""
            path.recover(run, i)
            path.materialize()
            path.verify(capture(source, i, refs[i]))

        interrupted(lib, h, records, count, (4, 7, 12, 15, 17), visit)
        print(name, count, "signed versions verified")


def main():
    """Run interruption controls and optional signed histories outside ordinary CI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--level", choices=("0", "3"), default="3")
    parser.add_argument("--tiny", type=Path)
    parser.add_argument("--full", type=Path)
    parser.add_argument("--worker", nargs=3)
    args = parser.parse_args()
    # Child processes must load the parent's exact compiled image.
    if args.worker:
        worker(*args.worker)
        return
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        root = Path(tmp)
        lib = bind_restart(native_bridge(root, "-O" + args.level, Path(__file__).with_suffix(".xlls")))
        controls(lib, root)
        # Tiny exercises a checkpoint after the common genesis.
        if args.tiny:
            accepted(lib, root, args.tiny, False)
        # Full has separate ticket and fallback anchors.
        if args.full:
            accepted(lib, root, args.full, True)
    print("verified restart controls passed", "-O" + args.level)


# Only the explicit offline driver may start a crash worker.
if __name__ == "__main__":
    main()
