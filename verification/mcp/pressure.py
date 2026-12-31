# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify stalled-peer eviction on one opt-in local Tiny test node."""

import argparse
import array
import asyncio
import fcntl
import json
import os
from pathlib import Path
import termios
import time

from client import connect, query
from observe import changes, lineage
from transport import frame, peer


def unread(sock):
    """Measure buffered reply bytes without draining the receive queue."""
    count = array.array("i", [0])
    fcntl.ioctl(sock, termios.FIONREAD, count, True)
    return count[0]


async def fill(sock, healthy):
    """Sample the independent client while the direct peer leaves replies unread."""
    data = b"".join(frame("tools/list", i) for i in range(2, 8194))
    start = stable = time.monotonic()
    sent = 0
    samples = []
    blocked = []
    previous = None
    next_read = 0
    # Limit the total bytes even if the service never stops reading.
    while sent < len(data):
        elapsed = time.monotonic() - start
        # Resume at the exact byte offset after each partial send.
        try:
            n = sock.send(data[sent:sent + 65536])
            assert n > 0
            sent += n
            continue
        # Record actual client-side EAGAIN without assuming a server syscall.
        except BlockingIOError:
            pending = unread(sock)
        # A remote close must follow sustained pressure while the client is live.
        except (BrokenPipeError, ConnectionResetError) as error:
            assert 29 <= elapsed <= 45 and blocked and previous[1] > 0
            assert blocked[-1]["stable"] >= 20
            return {"closedAfter": elapsed, "errno": error.errno,
                    "blocked": blocked, "samples": samples}
        # Restart the measured interval whenever either queue changes.
        if (sent, pending) != previous:
            previous = (sent, pending)
            stable = time.monotonic()
        hold = time.monotonic() - stable
        blocked.append({"elapsed": elapsed, "sent": sent, "unread": pending, "stable": hold})
        # Rate-limit the SDK reads independently of the direct write probes.
        if elapsed >= next_read:
            heads = await query(healthy, "heads", {})
            samples.append({"elapsed": time.monotonic() - start, "heads": heads})
            next_read = elapsed + 1
        await asyncio.sleep(0.2)
    raise AssertionError("request limit reached without eviction")


def verify_finality(report, current, path):
    """Check all ordered observations and select the interval under pressure."""
    observed = [s["heads"] for s in report["samples"]] + [current]
    assert all(h["genesis"] == current["genesis"] for h in observed)
    headers = [h["finalized"] for h in observed]
    assert all(a["slot"] <= b["slot"] for a, b in zip(headers, headers[1:])), "finality rollback"
    assert path[0] == headers[-1] and path[-1] == headers[0]
    assert all(header in path for header in headers)
    last = report["blocked"][-1]
    start = last["elapsed"] - last["stable"]
    # Require progress strictly inside the final unchanged queue interval.
    heads = [s["heads"] for s in report["samples"] if start < s["elapsed"] < last["elapsed"]]
    assert len(heads) >= 2
    old, new = heads[0]["finalized"], heads[-1]["finalized"]
    assert old["slot"] < new["slot"]
    return old, new


async def pressure(binary, directory):
    """Reconnect after eviction and verify the exact observed finalized path."""
    path = directory / "mcp.sock"
    assert path.is_socket() and not path.is_symlink()
    assert path.stat().st_uid == os.geteuid() and path.stat().st_mode & 0o777 == 0o600
    with peer(path) as sock:
        sock.sendall(frame("initialize", 1, protocolVersion="2025-11-25",
                           capabilities={}, clientInfo={"name": "pressure", "version": "1"}))
        with sock.makefile("rb") as stream:
            assert json.loads(stream.readline())["result"]["protocolVersion"] == "2025-11-25"
        sock.sendall(frame("notifications/initialized"))
        sock.setblocking(False)
        async with connect(binary, directory) as healthy:
            report = await fill(sock, healthy)
    async with connect(binary, directory) as fresh:
        current = await query(fresh, "heads", {})
        first = report["samples"][0]["heads"]["finalized"]
        path = await lineage(fresh, current["finalized"], first["slot"])
        old, new = verify_finality(report, current, path)
        report.update(reconnected=current, path=path, page=await changes(fresh, old, new))
    return report


# Run only against an explicitly supplied local test process.
if __name__ == "__main__":
    # Observation evidence depends on the SDK assertions being active.
    if not __debug__:
        raise SystemExit("Run verification with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    task = pressure(args.binary, args.directory.resolve())
    print(json.dumps(asyncio.run(asyncio.wait_for(task, 60)), sort_keys=True))
