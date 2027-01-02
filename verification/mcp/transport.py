# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run transport checks on a structural native fork outside routine CI."""

import argparse
import asyncio
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import select
import shutil
import socket
import subprocess
import tempfile
import time

from client import connect, query
from observe import stalled
from query import check_stopped, identity
from prefix import tip

ROOT = Path(__file__).resolve().parents[2]


def frame(method, identifier=None, **params):
    """Frame a raw request for partial-read and cancellation checks."""
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    # Notification IDs must be absent.
    if identifier is not None:
        message["id"] = identifier
    return json.dumps(message).encode() + b"\n"


@contextmanager
def peer(path):
    """Limit a direct test connection to the private socket."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(path))
        yield sock


async def fork(binary, directory):
    """Check all tools and independently derive the unselected sibling."""
    async with connect(binary, directory) as client:
        heads = await query(client, "heads", {})
        assert heads["best"]["slot"] == 2 and heads["finalized"]["slot"] == 0
        assert heads["revision"] == "4"
        best = heads["best"]["hash"]
        prefix = bytes.fromhex(heads["genesis"] + heads["finalized"]["posteriorRoot"])
        left = hashlib.blake2b(prefix + bytes(32) + bytes([1]) + bytes(200), digest_size=32).hexdigest()
        block = await query(client, "block", {"hash": left, "revision": "4"})
        assert block["blocks"][0]["slot"] == 1
        ancestry = await query(client, "ancestry", {"hash": best, "depth": 16})
        assert ancestry["blocks"] == [heads["best"], heads["finalized"]]
        key, end = "00" * 31, "ff" * 31
        assert (await query(client, "state", {"hash": left, "key": key}))["value"] == ""
        assert (await query(client, "state", {"hash": best, "key": end}))["value"] is None
        changes = await query(client, "changes", {"from": left, "to": best, "lo": key, "hi": end})
        assert changes["changes"] == [{"key": key, "before": "", "after": b"right".hex()}]
        await query(client, "heads", {"revision": "3"}, "stale")
        await query(client, "block", {"hash": "00" * 32}, "unknown_or_pruned")
        return heads


def exercise(binary, directory):
    """Check interleaved clients, pipelining, cancellation and unread replies."""
    path = directory / "mcp.sock"
    assert path.stat().st_mode & 0o777 == 0o600
    init = frame("initialize", 1, protocolVersion="2025-11-25", capabilities={},
                 clientInfo={"name": "fixture", "version": "1"})
    notice = frame("notifications/initialized")
    # Disconnect during an incomplete frame, then reject an overlong line.
    with peer(path) as sock:
        sock.sendall(init[:20])
    with peer(path) as sock:
        sock.sendall(b"x" * 8193)
        assert not sock.recv(1)
    with peer(path) as stalled, peer(path) as sock:
        stalled.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        stalled.sendall(init + notice)
        stalled.setblocking(False)
        flood = frame("tools/list", 2) * 256
        sent = 0
        # Stop writing as soon as the stalled connection applies backpressure.
        while sent < len(flood):
            # Send only the remaining bytes after a partial write.
            try:
                sent += stalled.send(flood[sent:])
            # Leave the unread peer connected while exercising the other client.
            except BlockingIOError:
                break
        assert sent > 0
        sock.sendall(init[:2])
        time.sleep(0.01)
        cancel = frame("notifications/cancelled", requestId="a").replace(b'"a"', b'"\\u0061"')
        sock.sendall(init[2:] + notice + frame("tools/call", "a", name="chain_heads")
                     + cancel + frame("ping", 4))
        with sock.makefile("rb") as stream:
            assert json.loads(stream.readline())["id"] == 1
            assert json.loads(stream.readline())["id"] == 4
        return asyncio.run(asyncio.wait_for(fork(binary, directory), 5))


async def moved(binary, directory, original):
    """Observe a local fork choice with unread stdout, independent of finality."""
    with stalled(binary, directory):
        async with connect(binary, directory) as client:
            # Reject an early switch before the second reader stopped consuming replies.
            baseline = await query(client, "heads", {})
            assert baseline == original and baseline["revision"] == "4"
            # This structural fixture moves only the best pointer at tick 1500.
            while True:
                heads = await query(client, "heads", {})
                # Stop at the first new pin to check the exact transition.
                if heads["revision"] != baseline["revision"]:
                    break
                await asyncio.sleep(0.05)
            assert heads["revision"] == "5"
            assert heads["best"]["slot"] == 1
            assert heads["finalized"] == original["finalized"]
            await query(client, "heads", {"revision": "4"}, "stale")
            old = await query(client, "block", {"hash": original["best"]["hash"]})
            assert old["blocks"] == [original["best"]]
            args = {"from": original["best"]["hash"], "to": heads["best"]["hash"],
                    "lo": "00" * 31, "hi": "ff" * 31}
            changed = await query(client, "changes", args)
            assert changed["changes"] == [{"key": "00" * 31, "before": b"right".hex(), "after": ""}]


@contextmanager
def listener(args, directory, control):
    """Supply external pins before the first tick and always reap the owned fixture."""
    with subprocess.Popen(args, cwd=directory, env={"PATH": ""}, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(control)
            proc.stdin.flush()
            yield proc
        finally:
            # Never signal a completed process or another listener sharing the path.
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)


def handshake_deadline(binary, directory, database, control):
    """Drive exact accept-relative times with three independent sessions."""
    path = directory / "mcp.sock"
    args = [binary, "deadline", directory, database]
    with listener(args, directory, control) as proc:
        def tick():
            """Run all queued traffic before inspecting any response."""
            proc.stdin.write(b"t")
            proc.stdin.flush()
            assert select.select([proc.stdout], [], [], 3)[0]
            assert proc.stdout.read(1) == b"t"

        limit = time.monotonic() + 3
        # The fixture binds before blocking on the first clock signal.
        while not path.exists():
            assert proc.poll() is None and time.monotonic() < limit
            time.sleep(0.01)
        init = frame("initialize", 1, protocolVersion="2025-11-25", capabilities={},
                     clientInfo={"name": "deadline", "version": "1"})
        with peer(path) as early, peer(path) as halfway, peer(path) as ready:
            early.sendall(frame("ping", 1))
            halfway.sendall(init)
            ready.sendall(init + frame("notifications/initialized"))
            with early.makefile("rb") as a, halfway.makefile("rb") as b, ready.makefile("rb") as c:
                tick()
                # All three are accepted and can receive their first response at 0 ms.
                for stream in (a, b, c):
                    assert "result" in json.loads(stream.readline())
                # Activity at 29999 ms must not renew an incomplete handshake.
                for sock in (early, halfway, ready):
                    sock.sendall(frame("ping", 2))
                tick()
                # The deadline has not yet been reached for any session.
                for stream in (a, b, c):
                    assert json.loads(stream.readline())["id"] == 2
                ready.sendall(frame("ping", 3))
                tick()
                assert json.loads(c.readline())["id"] == 3
                assert a.readline() == b"" and b.readline() == b""
        proc.stdin.write(b"q")
        proc.stdin.flush()
        assert proc.wait(timeout=3) == 0


def verify(source):
    """Run a copied native binary, interrupt it and reopen the same fork."""
    with tempfile.TemporaryDirectory(prefix="m", dir=ROOT / "build") as tmp:
        directory = Path(tmp)
        binary = Path(shutil.copy2(source, directory / "fixture"))
        path = directory / "mcp.sock"
        database = directory / "owner"
        database.mkdir(mode=0o700)
        store_id = identity()
        args = [binary, "init", directory, database]
        # The child supplies the full-mode zero byte. Keep all other identity fields external.
        init = subprocess.run(args, cwd=tmp, env={"PATH": ""}, timeout=5, input=store_id[:96],
                              stdout=subprocess.PIPE, check=True)
        head = check_stopped(database, store_id)
        assert init.stdout == head
        control = store_id[:96] + head
        args[1] = "run"
        # A stale external head must fail before a listener can start.
        stale = store_id[:96] + tip(store_id, 0, 0, bytes(32), b"")
        assert subprocess.run(args, cwd=tmp, env={"PATH": ""}, timeout=5, input=stale).returncode == 1
        assert not path.exists()
        # Preserve unrelated files at the socket path during failed startup.
        path.write_text("keep")
        assert subprocess.run(args, cwd=tmp, env={"PATH": ""}, timeout=5, input=control).returncode == 1
        assert path.read_text() == "keep"
        path.unlink()
        # Verify stale socket recovery after an abrupt stop.
        for restart in (False, True):
            with listener(args, directory, control) as proc:
                deadline = time.monotonic() + 3
                # A stale entry can exist before the new listener is live.
                while True:
                    assert proc.poll() is None and time.monotonic() < deadline
                    # Probe readiness without consuming the test session.
                    try:
                        with peer(path):
                            break
                    # Retry while the old socket is removed and the new one bound.
                    except (FileNotFoundError, ConnectionRefusedError):
                        time.sleep(0.01)
                heads = exercise(binary, directory)
                # Normal completion removes only the owned socket.
                if restart:
                    assert heads == original
                    assert proc.wait(timeout=12) == 0
                    assert not path.exists()
                # Terminate the first run before service cleanup.
                else:
                    original = heads
                    proc.kill()
                    assert proc.wait(timeout=3) < 0
                    assert path.exists()
            assert check_stopped(database, store_id) == head
        handshake_deadline(binary, directory, database, control)
        args[1] = "move"
        with listener(args, directory, control) as proc:
            # The fresh process must expose the same pathname on reopen.
            deadline = time.monotonic() + 3
            # Wait for the move fixture to bind after clean shutdown.
            while not path.exists():
                assert proc.poll() is None and time.monotonic() < deadline
                time.sleep(0.01)
            asyncio.run(asyncio.wait_for(moved(binary, directory, original), 6))
            assert proc.wait(timeout=12) == 0
            assert proc.stdout.read() == check_stopped(database, store_id, moved=True)
        print(source.name, "native SDK, fork, cancellation, unread replies and restart passed")


# Compile fixtures independently so the client never needs a toolchain at runtime.
if __name__ == "__main__":
    # Assertions drive protocol messages as well as validating the replies.
    if not __debug__:
        raise RuntimeError("transport verification requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    verify(parser.parse_args().binary)
