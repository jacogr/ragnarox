# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reproduce a delayed round-two commit in an isolated six-owner Tiny build."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import shutil
import struct
import tempfile

from epochgrid import PIN, ROOT, agreement, digest, fixture, inspect, owner, prepare, read_stopped, ready, require, until


def overlay(directory):
    """Instrument a fresh copy only. Leave the normal slot limit and driver untouched."""
    shutil.copytree(ROOT / "node", directory)

    def edit(module, old, new):
        """Refuse an ambiguous or changed source location."""
        path = directory / (module + ".xlls")
        source = path.read_text()
        require(source.count(old) == 1, (module, old))
        path.write_text(source.replace(old, new))

    # Skip slot thirteen so a later eligible child can extend the recovered head.
    edit("localchain", "&ret icmp ule i32 %slot, 12",
         "&ret or i1 &(icmp ule i32 %slot, 12), &(icmp eq i32 %slot, 14)")
    gate = "&if !@branch.supported(%slot) { &ret true }"
    edit("localchain", gate, gate + """
	; Offer the extra slot only after selection and finality agree on eleven.
	&if icmp eq i32 %slot, 14 {
		; Avoid extending the sibling while a delayed proof remains outstanding.
		&if icmp ne i32 ~chain/entries/data[~chain/finalized]/slot, 11 { &ret true }
		; The normal author must select the recovered anchor as parent.
		&if icmp ne i64 ~chain/finalized, ~b/best { &ret true }
	}""")
    # Keep one real CE241 stream deferred until the returning owner prevotes.
    edit("driver", "&import <rx-node:deferred>", "&import <rx-finality:vote> { @finality.decode }\n&import <rx-node:deferred>")
    call = "%action = @deferred.poll"
    edit("driver", call, """; Hold only the original signed evidence from public peer four.
	&if and i1 &(icmp eq i8 ~f/position, 5), &(icmp eq i64 %peer, 4) {
		~hash: [32 x i8]
		; Only a valid signature can qualify for the delay.
		&if %item = @finality.decode(~f/chain/config, ~f/snapshot/context/set, %body, ~hash) {
			; Never delay another round or a prevote.
			&if and i1 &(icmp eq i64 %item/vote/round, 2), &(icmp eq i8 %item/vote/phase, 2) {
				; Keep the evidence session responsible for the original token.
				&if icmp ult i64 ~f/retained/current, 3 { &ret &NetworkDecision::Defer }
				; Release after the next local prevote without modifying the body.
				&if and i1 &(icmp eq i64 ~f/retained/current, 3), &(icmp eq i8 ~f/phase, 1) { &ret &NetworkDecision::Defer }
			}
		}
	}
	""" + call)
    # Record publications and the exact callback snapshot before each public signature.
    publish = "&ret @network.session.snapshot(~net/grid/session, ~net/grid/chain,"
    edit("driver", publish, """; Record the revision and the newly published anchor.
	~event: [4 x i64]
	~event[0] = 91
	~event[1] = ~net/branch/heads/revision
	~event[2] = zext i32 ~net/grid/chain/entries/data[~net/branch/best]/slot to i64
	~event[3] = zext i32 ~net/grid/chain/entries/data[~net/grid/chain/finalized]/slot to i64
	&try icmp eq i64 &(@write(2, &addr(~event[0]), 32)), 32
	""" + publish)
    edit("voter", "hints: %DeferredBallots,", "hints: %DeferredBallots, cached: i64,")
    tick = "~f/tick = add i64 %now, 100"
    edit("voter", tick, "~f/cached = %best\n	" + tick)
    event = "~event: [2 x i64]"
    edit("voter", event, """; Record selection and local cursor immediately before signing.
		%stored = &try(success) @chain.find(~f/chain, ~f/snapshot/heads/best/hash)
		%anchor = &try(success) @chain.find(~f/chain, ~f/snapshot/heads/finalized/hash)
		~trace: [10 x i64]
		~trace[0] = 90
		~trace[1] = ~f/snapshot/heads/revision
		~trace[2] = ~f/snapshot/state/round
		~trace[3] = ~f/retained/current
		~trace[4] = zext i32 ~f/chain/entries/data[~f/cached]/slot to i64
		~trace[5] = zext i32 ~f/chain/entries/data[%stored]/slot to i64
		~trace[6] = zext i32 ~f/chain/entries/data[~f/chain/finalized]/slot to i64
		~trace[7] = zext i32 ~f/chain/entries/data[%anchor]/slot to i64
		~trace[8] = ~f/snapshot/state/previous/estimate
		~trace[9] = ~f/snapshot/state/current/ghost
		&try icmp eq i64 &(@write(2, &addr(~trace[0]), 80)), 80
		""" + event)


def launch(binary, base):
    """Stop the sixth validator after ten and restart it just inside slot twelve."""
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        path = Path(directory)
        srs = path / "stf/safrole/zcash-srs-2-11-uncompressed.bin"
        srs.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "vendor/ark-vrf/data/srs/bls12-381-srs-2-11-uncompressed-zcash.bin", srs)
        header, _, _, record = fixture(path)
        require(digest(header) == PIN, "wrong fixture genesis")
        # Pin the same six public identities as the epoch grid.
        for i in range(6):
            (path / f"{i}.rxn").write_bytes(b"RXN1" + bytes([i]) + record)
        commands, start = prepare(binary, path, base, epoch_offset=-60)
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for command in commands[:5]]
        # Establish five continuous writers before the late peer joins.
        for child in owners:
            ready(child)
        with owner(commands[5]) as late:
            ready(late)
            until(start + 65.5, owners + [late])
        until(start + 72.1, owners)
        late = stack.enter_context(owner(commands[5]))
        ready(late)
        until(start + 104, owners + [late])


def callbacks(base, index, rows, node):
    """Match every callback to its unique reservation, target and active heads."""
    history = node["history"]
    slots = [b["slot"] for b in history.values()]
    reserved = {}
    # Reconstruct each signed message from the exact header and posterior.
    for key, raw in rows.items():
        # Other journals have independent namespaces.
        if len(key) != 50 or key[:1] != b"G":
            continue
        require(len(raw) == 246, "incomplete reservation")
        prefix = b"RXGV1" + PIN + key[33:] + index.to_bytes(2, "little")
        targets = []
        # The digest must bind a single verified target on this owner's branch.
        for h, block in history.items():
            link = rows[b"H" + bytes.fromhex(h)]
            message = prefix + link[64:-32] + link[:32]
            # The signed position is the pin in this fixed-roster test.
            if digest(message) == raw[118:150]:
                targets.append((block["slot"], len(message)))
        require(len(targets) == 1, "ambiguous reservation")
        reserved[struct.unpack("<QB", key[41:])] = targets[0]

    records = iter(struct.iter_unpack("<QQ", (base / f"{index}.err").read_bytes()))
    third, releases = [], []
    # Each extended record starts with a distinct tag and revision.
    for tag, revision in records:
        # Capture the publication that separates the two round-three steps.
        if tag == 91:
            best, final = next(records)
            # Record the recovered anchor only after both heads agree.
            if best == final == 11:
                releases.append(revision)
        # Read the complete native observation followed by the normal callback.
        elif tag == 90:
            number, cursor = next(records)
            cache, best = next(records)
            anchor, final = next(records)
            estimate, ghost = next(records)
            call, length = next(records)
            require(number == cursor and cache == best and anchor == final and best != final, "stale callback")
            phase = call - 2
            target, size = reserved.pop((number, phase))
            require(size == length, "wrong request size")
            # Only the returning owner must take the deliberately delayed path.
            if index == 5 and number == 3:
                support = estimate if phase == 1 else ghost
                third.append((revision, phase, best, final, target, slots[support]))
        # The only standalone records are authenticated grid greetings.
        else:
            require(tag in (0, 1), "unexpected callback")
    require(not reserved, "unobserved reservation")
    # Require the late proof between the prevote and precommit, without fixed revision numbers.
    if index == 5:
        require(len(third) == 2 and len(releases) == 1, "missing delayed decision")
        require(third[0][0] < releases[0] < third[1][0], "wrong publication order")
        require(third[0][1:] == (1, 12, 10, 11, 11), "wrong estimate or prevote")
        # A fifth external prevote may move the current GHOST from eleven to fourteen.
        _, phase, best, final, target, ghost = third[1]
        require((phase, best, final) == (2, 14, 11) and target == ghost and ghost in (11, 14),
                "wrong GHOST or precommit")
        print("returning owner", third, "published eleven at", releases[0])


def verify(base, level):
    """Require common finality on the genuine descendant across six closed stores."""
    nodes = []
    # Inspect only after all writers have exited.
    for index in range(6):
        rows = read_stopped(base / str(index))
        node = inspect(rows, level, True, expected_genesis=PIN)
        nodes.append(node)
        history = node["history"]
        tip = history[node["best"]]
        require(node["best"] == node["finalized"] and tip["slot"] == 14, "missing finality")
        require(history[tip["parent"]]["slot"] == 11, "wrong parent")
        callbacks(base, index, rows, node)
    print(level, "verified signatures", agreement(nodes)["checked_signatures"])


def main():
    """Create a diagnostic source directory or run its linked image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--level", choices=("0", "3"))
    args = parser.parse_args()
    # Source preparation is separate from linking the transport and signing archive.
    if args.binary is None:
        overlay(args.directory)
        return
    require(args.level is not None, "missing optimization level")
    base = args.directory.resolve()
    launch(args.binary, base)
    verify(base, args.level)


# Imports must never open a listener.
if __name__ == "__main__":
    main()
