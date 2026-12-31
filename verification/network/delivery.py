# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise Tiny callback boundaries without a transport or shared database."""

from pathlib import Path
import tempfile

from application import Application, application
from reportbranch import ROOT, durable, genesis, native, next_block, package, producer


def require(ok, message):
    """Keep checks enabled under Python optimization."""
    # Report the first failing boundary, including the stream kind.
    if not ok:
        raise ValueError(message)


def exchange(kind, src, dst):
    """Supply complete messages and separately exercise malformed deliveries."""
    request = src.request(kind, dst.local)
    bad = (request[0][:-1],)
    require(dst.handle(kind, src.local, bad) is None, f"CE {kind} truncated request")
    require(dst.handle(kind, src.local, request * 2) is None, f"CE {kind} extra body")
    # A same-size signature mutation must fail without changing observations.
    if kind in (145, 240):
        before = dst.observations()
        damaged = (request[0][:-1] + bytes([request[0][-1] ^ 1]),)
        require(dst.handle(kind, src.local, damaged) is None, f"CE {kind} altered evidence")
        require(dst.observations() == before, f"CE {kind} mutated log")
    reply = dst.handle(kind, src.local, request)
    require(reply is not None, f"CE {kind} request")
    # Replay the request before receiving the original clean response.
    require(dst.handle(kind, src.local, request) == reply, f"CE {kind} repeated request")
    # Proof truncation or a missing final body cannot authorize delivery.
    if reply:
        damaged = reply[:-1] + (reply[-1][:-1],)
        require(not src.receive(kind, dst.local, request, damaged), f"CE {kind} damaged proof")
        require(not src.receive(kind, dst.local, request, reply[:-1]), f"CE {kind} incomplete")
        require(not src.receive(kind, dst.local, bad, reply), f"CE {kind} wrong request")
    require(src.receive(kind, dst.local, request, reply), f"CE {kind} response")
    require(src.receive(kind, dst.local, request, reply), f"CE {kind} duplicate response")


def exercise(path, level):
    """Drive six archives from one checked engine to isolate the callbacks."""
    (path / "author").mkdir()
    (path / "db").mkdir()
    fn = producer(path / "author", level)
    engine = native(path, ROOT / "build/conformance", level)
    db = durable.library(path / "db", level)
    files = [path / f"{i}.sqlite" for i in range(6)]
    first = application(path, level, 6, 0, files[0])
    # Share immutable compiled code only, with distinct identities and stores.
    apps = [first] + [Application(first.lib, 6, i, files[i]) for i in range(1, 6)]

    def publish(wire):
        """Pass the exact accepted wire after each archive reopens."""
        # Keep each application's view bound to its own database.
        for app, file in zip(apps, files):
            durable.restore(db, engine, wire, file)
            app.imported(engine, wire)

    header, state = genesis(6)
    engine.start(header, state)
    publish(header)
    # Prepare the work on the slot-one posterior before accepting the guarantee.
    for slot in (1, 2):
        wire = next_block(engine, 6, slot, producer=fn)
        engine.step(wire, slot)
        publish(wire)
        # Both registered guarantors retain their local production result.
        if slot == 1:
            data = package(engine)
            apps[0].produced(data)
            apps[3].produced(data)
    # A configured validator cannot sign before its own durable receipt.
    try:
        apps[0].request(141, apps[3].local)
    # Missing storage must fail closed even with a valid public identity.
    except ValueError:
        pass
    # Treat a released signature as a failed test.
    else:
        raise ValueError("premature assurance")
    # Reverse arrival order exercises sorting. Author three also votes locally.
    for i in reversed(range(5)):
        server = apps[3 if i != 3 else 0]
        request = apps[i].request(137, server.local)
        require(apps[2].handle(137, apps[i].local, request) is None, "unsigned producer")
        require(server.handle(137, apps[5].local, request) is None, "wrong column")
        exchange(137, apps[i], server)
        vote = apps[i].request(141, apps[3].local)
        require(apps[2].handle(141, apps[i].local, vote) is None, "wrong receiving author")
        require(apps[3].handle(141, apps[5].local, vote) is None, "wrong assurance signer")
        exchange(141, apps[i], apps[3])
    rows = apps[3].assurances()
    require([int.from_bytes(row[1:3], "little") for row in rows] == list(range(5)), "order")
    wire = next_block(engine, 6, 3, assurances=rows)
    engine.step(wire, 3)
    publish(wire)
    require(apps[3].handle(141, apps[0].local, vote) is None, "retired assurance")
    # Only three distinct authenticated parity shards release this bundle.
    for i in range(3):
        require(apps[5].recovered is None, "early bundle")
        exchange(138, apps[5], apps[i])
    require(apps[5].recovered == data, "wrong bundle")
    # The five assurers request the direct bundle from a guarantor.
    for i in range(5):
        exchange(147, apps[i], apps[3 if i != 3 else 0])
    # Each signer contributes one claim and one verified judgment.
    for i in range(6):
        exchange(240, apps[i], apps[0])
        exchange(145, apps[i], apps[0])
        require(len(apps[0].observations()) == 9 + 4 * (i + 1), "duplicate observation")
        require(apps[0].audited == (i >= 4), "quorum")
    before = apps[0].observations()
    apps[0].imported(engine, wire)
    require(apps[0].observations() == before and apps[0].audited, "lost duplicate head")
    print(level, engine.root.hex(), "six Tiny archives, five assurances, three parity shards")


# Build each local level separately to avoid native library reuse.
if __name__ == "__main__":
    # Temporary archives and libraries stay inside the checkout.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            exercise(Path(directory), level)
