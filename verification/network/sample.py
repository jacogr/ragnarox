# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Matched local transport samples, one backend per fresh process."""

import argparse
from contextlib import ExitStack
import ctypes as c
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

from adapter import (ROOT, config, PROTOCOLS, View, Config, Command, Event, U, build_library,
                     fixtures, require, view)


HERE = Path(__file__).resolve().parent


def diagnostic_root(out):
    """Instrument only the temporary transport used for a separate count run."""
    root = out / "network"
    root.mkdir()
    # Keep every relative project import identical except the dispatch observer.
    for path in (ROOT / "network").glob("*.xlls"):
        data = path.read_text()
        # Successful event delivery is the shared boundary for all opcodes.
        if path.name == "transport.xlls":
            anchor = "&ret ~event"
            require(data.count(anchor) == 1, "transport fixture changed")
            data = data.replace(anchor, "@meter.add(~command, ~event)\n\t" + anchor)
            data += (HERE / "meter.inc").read_text()
        (root / path.name).write_text(data)
    return root


def digest(path):
    """Hash the image in bounded chunks before recording loaded RSS."""
    result = sha256()
    with path.open("rb") as stream:
        # Keep the scratch allocation independent of the adapter size.
        while chunk := stream.read(65536):
            result.update(chunk)
    return result.hexdigest()


def linked(out, adapter, bounded, counts):
    """Build the same native framing and endpoint bridge for each run."""
    roots = ["-I", "fixture=verification/network"]
    # Keep zero-wait sampling independent of optional wait hooks.
    if bounded:
        roots.append("-Dsample_wait")
    # Keep counters out of the measured executable.
    if counts:
        roots += ["-Dsample_count", "-I", f"rx-network={diagnostic_root(out)}"]
    lib = build_library(out, HERE / "sample.xlls", roots, level="-O3", libraries=(adapter.resolve(),))
    # Reject a different provider selected by a shared library install name.
    resolve = c.CDLL(None).dladdr
    resolve.argtypes = [c.c_void_p, c.POINTER(c.c_void_p)]
    resolve.restype = c.c_int
    expected = digest(adapter)
    # Check every ABI entry against the exact supplied binary, including wait hooks.
    symbols = ["rx_net_bind", "rx_net_call", "rx_net_shutdown"]
    # Optional builds require the wait symbols from the same provider.
    if bounded:
        symbols.extend(["rx_arm", "rx_idle"])
    # The first member of Dl_info is the shared image path on Linux and Darwin.
    for symbol in symbols:
        info = (c.c_void_p * 4)()
        require(resolve(getattr(lib, symbol), info) and info[0], "unresolved provider")
        path = Path(os.fsdecode(c.string_at(info[0])))
        require(digest(path) == expected, "different loaded provider")
    # Export the meter only when the diagnostic root is in use.
    if counts:
        lib.rx_meter.argtypes = [c.POINTER(U)]
        lib.rx_meter.restype = None
    ptr = c.c_void_p
    # Match the borrowed native records before constructing any endpoint.
    for name, args in (("test_layout", [U]*4), ("test_bind", [ptr]*2),
                       ("test_shutdown", [ptr]),
                       ("connect", [ptr]*4+[c.c_bool]), ("disconnect", [ptr]*3),
                       ("peer", [ptr, c.c_bool, ptr]),
                       ("batch", [ptr, ptr, U] + [c.c_uint8] + [ptr]*3)):
        fn = getattr(lib, "rx_" + name)
        fn.argtypes = args
        fn.restype = c.c_bool
    lib.rx_pair_size.argtypes = []
    lib.rx_pair_size.restype = U
    require(lib.rx_test_layout(*map(c.sizeof, (ptr, Config, Command, Event))), "layout")
    return lib


def snapshot():
    """Sample all process threads and current resident bytes outside timing."""
    pid = str(os.getpid())
    # Linux reports both values without helper processes.
    if sys.platform.startswith("linux"):
        data = Path("/proc/self/status").read_text().splitlines()
        values = {row.split(":")[0]: int(row.split()[1]) for row in data
                  if row.startswith(("Threads:", "VmRSS:"))}
        return dict(threads=values["Threads"], rss=1024 * values["VmRSS"])
    # Darwin exposes separate rows for all active worker threads.
    rss = subprocess.check_output(["ps", "-o", "rss=", "-p", pid])
    threads = subprocess.check_output(["ps", "-M", "-p", pid]).splitlines()
    return dict(threads=len(threads)-1, rss=int(rss)*1024)


def sample(calls, count):
    """Include all worker CPU and one host-to-xllc boundary per sample."""
    values = [0] * count
    start = time.process_time_ns()
    wall = time.perf_counter_ns()
    # Cycle through all established connections at equal application load.
    for i in range(count):
        run, args = calls[i % len(calls)]
        begin = time.perf_counter_ns()
        ok = run(*args)
        values[i] = time.perf_counter_ns() - begin
        require(ok, "incomplete sample")
    elapsed = time.perf_counter_ns() - wall
    return dict(wall_ns=elapsed, cpu_ns=time.process_time_ns()-start, latency_ns=values)


def read_counts(lib):
    """Read and reset the single calling thread's diagnostic counters."""
    values = (U * 35)()
    lib.rx_meter(values)
    return dict(calls=values[:15], pending=values[15:30], offered=values[30], sent=values[31],
                initialized=values[32], received=values[33], idle=values[34])


def rounds(lib, calls, count, size, counts):
    """Measure complete concurrent rounds or check boundary totals, never both."""
    # Warm up one complete batch per shape before either kind of observation.
    warm, args = calls[0]
    require(warm(*args), "warmup")
    # Discard registration, setup and warmup traffic.
    if counts:
        read_counts(lib)
        # The diagnostic run takes no timestamps in the transfer loop.
        for _ in range(count):
            run, args = calls[0]
            require(run(*args), "incomplete diagnostic")
        result = read_counts(lib)
        require(result["sent"] == result["received"] == size * count, "delivery mismatch")
        return result
    result = sample(calls, count)
    latency = sorted(result["latency_ns"])
    result.update(median_ns=statistics.median(latency), p95_ns=latency[(95*count-1)//100],
                  cpu_ns_per_round=result["cpu_ns"]/count,
                  mib_per_second=size*count*1e9/(2**20 * result["wall_ns"]))
    return result


def shutdown(lib, nodes, i):
    """Retire the original slot, including pending work."""
    require(lib.rx_test_shutdown(c.byref(nodes, i*c.sizeof(c.c_void_p))) and not nodes[i], "shutdown")


def disconnect(lib, args):
    """Require both handles to retire before releasing the endpoints."""
    require(lib.rx_disconnect(*args), "incomplete disconnect")


def measure(lib, peers, sizes, count, counts):
    """One local hub, one distinct public endpoint per connected leaf."""
    results = dict(loaded=snapshot())
    # Preallocate separate native pair state. Each leaf has separate send and receive buffers.
    with ExitStack() as stack:
        n = len(peers) - 1
        nodes = (c.c_void_p * (n + 1))()
        owners = [c.byref(nodes, i*c.sizeof(c.c_void_p)) for i in range(n+1)]
        # Every socket pins all and only its scheduled counterparts.
        for i, own in enumerate(peers):
            cfg = config(own, peers[:1] if i else peers[1:], PROTOCOLS)
            require(lib.rx_test_bind(owners[i], c.byref(cfg)), "bind")
            stack.callback(shutdown, lib, nodes, i)
        stride = lib.rx_pair_size()
        require(stride > 0 and stride % 8 == 0, "pair stride")
        storage = ((U * (stride//8)) * n)()
        pairs = [(storage[i], owners[0], owners[i+1]) for i in range(n)]
        setup = [(lib.rx_connect, (*args, c.byref(view(peer[0])), False))
                 for args, peer in zip(pairs, peers[1:], strict=True)]
        results["bound"] = snapshot()
        # Do not present diagnostic handshakes as comparable timing samples.
        if counts:
            read_counts(lib)
            # Establish the same connections in the same order as in timed runs.
            for run, args in setup:
                require(run(*args), "incomplete handshake")
            results["handshake"] = read_counts(lib)
        # Handshake samples remain distinct from established stream throughput.
        else:
            results["handshake"] = sample(setup, len(setup))
        # Verify the acceptor's view of the public initiating identity as well.
        for args in pairs:
            stack.callback(disconnect, lib, args)
            key = View()
            require(lib.rx_peer(args[0], True, c.byref(key)) and key.size == 32
                    and c.string_at(key.data, 32) == peers[0][0], "initiator")
        results["connected"] = snapshot()
        cap = max(max(row) for row in sizes.values())
        wire = (View * n)(*(view((c.c_ubyte*(cap+5))()) for _ in pairs))
        dst = (View * n)(*(view((c.c_ubyte*cap)()) for _ in pairs))
        # Measure complete streams including framing, byte checks and both FINs.
        for name, shape in sizes.items():
            kind = 141 if len(shape) == 1 else 137
            buffers = [(bytes(range(256)) * ((size + 255)//256))[:size] for size in shape]
            frames = (View * len(shape))(*map(view, buffers))
            framed = bytes([kind]) + b"".join(len(b).to_bytes(4, "little") + b for b in buffers)
            calls = [(lib.rx_batch, (storage, nodes, n, kind, frames, wire, dst))]
            size = len(framed) * n
            results[name] = rounds(lib, calls, count, size, counts)
            results[name].update(bodies=shape, bytes_per_round=size, wire_sha256=sha256(framed).hexdigest())
            results[name]["resident"] = snapshot()
    results["rss_delta"] = results["shard"]["resident"]["rss"] - results["loaded"]["rss"]
    results["closed"] = snapshot()
    return results


def main():
    """Emit raw observations for one isolated transport build."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    parser.add_argument("--links", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--bounded", action="store_true")
    parser.add_argument("--counts", action="store_true")
    options = parser.parse_args()
    require(1 <= options.links <= 64 and 1 <= options.rounds <= 10000, "workload limit")
    peers = fixtures(options.identities, range(options.links+1))
    records = b"".join(len(b).to_bytes(2, "little") + b for peer in peers for b in peer)
    sizes = dict(tiny=[97], full=[139], shard=[34, 16384, 65536, 330])
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
        lib = linked(Path(directory), options.adapter, options.bounded, options.counts)
        results = measure(lib, peers, sizes, options.rounds, options.counts)
        results.update(counts=options.counts, rounds=options.rounds, identities_sha256=sha256(records).hexdigest(),
                       bounded=options.bounded, links=options.links, machine=platform.machine(), host=platform.platform(),
                       adapter_bytes=options.adapter.stat().st_size,
                       digest=digest(options.adapter))
        print(json.dumps(results))


# Require explicit invocation for timing.
if __name__ == "__main__":
    main()
