# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Loopback delivery using the xllc pair scheduler."""

import argparse
from contextlib import ExitStack, closing
import ctypes as c
from pathlib import Path
import tempfile

from adapter import ROOT, Endpoint, View, build_library, fixtures, library, require, view

HERE = Path(__file__).resolve().parent
LIMIT = 1 << 20


def driver(out, adapter, level):
    """Compile and bind the scheduler with the selected transport backend."""
    ptr = c.c_void_p
    flag = c.c_bool
    lib = build_library(out, HERE / "pair.xlls", ["-I", "rx-network=network", "-I", "rx-codecs=codecs"],
                        level=level, libraries=(adapter.resolve(),))
    lib.rx_name.argtypes = [ptr, flag, c.c_uint64, ptr]
    lib.rx_name.restype = c.c_uint64
    lib.rx_pair_size.restype = c.c_uint64
    # The pair and endpoints remain in stable host storage.
    for name, args in (("connect", [ptr, flag]), ("disconnect", []), ("open", [c.c_uint8]),
                       ("body", [flag, ptr, ptr, ptr, ptr]), ("end", [flag, flag])):
        fn = getattr(lib, "rx_" + name)
        fn.argtypes = [ptr]*3 + args
        fn.restype = flag
    lib.rx_peer.argtypes = [ptr, flag, ptr]
    lib.rx_peer.restype = flag
    return lib


class Peer(Endpoint):
    """Bind the xllc-generated immutable list on one dedicated listener."""

    def __init__(self, image, lib, own, peers, genesis, local=False):
        """Keep standard and local listeners disjoint, including their link handles."""
        names = []
        # The local profile never advertises a builder variant.
        for index in range(1 if local else 2):
            out = c.create_string_buffer(81)
            size = lib.rx_name(c.byref(view(genesis)), local, index, out)
            require(0 < size <= len(out), "protocol name")
            names.append(out.raw[:size])
        self.profile = tuple(names)
        self.key = own[0]
        super().__init__(image, own, peers, self.profile)


class Pair:
    """One dial and accept, with no transfer of endpoint ownership."""

    def __init__(self, lib, left, right):
        """Authenticate the receiver using the exact fixture key."""
        require(left.profile == right.profile, "different protocol lists")
        self.lib = lib
        self.storage = (c.c_uint64 * ((lib.rx_pair_size()+7)//8))()
        self.args = (self.storage, c.byref(left.owner), c.byref(right.owner))
        self.wire = (c.c_ubyte * (LIMIT+5))()
        self.data = (c.c_ubyte * LIMIT)()
        local = len(left.profile) == 1
        # Clean up partial connections before returning an error to the fixture.
        try:
            require(lib.rx_connect(*self.args, c.byref(view(right.key)), local), "pair handshake")
            require(self.peer(True) == left.key and self.peer(False) == right.key, "unexpected peer")
        # No context manager owns this pair until initialization returns.
        except BaseException:
            lib.rx_disconnect(*self.args)
            raise

    def peer(self, request):
        """Obtain the raw authenticated key seen by the receiving party."""
        result = View()
        require(self.lib.rx_peer(self.storage, request, c.byref(result)), "identity")
        require(result.size == 32, "identity size")
        return c.string_at(result.data, result.size)

    def transfer(self, request, body):
        """Give the application only the completed receive buffer prefix."""
        length = c.c_uint64()
        require(self.lib.rx_body(*self.args, request, c.byref(view(body)), c.byref(view(self.wire)),
                                 c.byref(view(self.data)), c.byref(length)), "body transfer")
        require(length.value <= LIMIT, "oversized result")
        return c.string_at(self.data, length.value)

    def handshake(self, left, right):
        """Exchange one handshake in each direction on UP zero."""
        require(self.lib.rx_open(*self.args, 0), "open UP 0")
        return self.transfer(True, left), self.transfer(False, right)

    def call(self, kind, messages, handler):
        """Dispatch a completed request and return only cleanly finished replies."""
        require(128 <= kind <= 255, "CE kind")
        require(self.lib.rx_open(*self.args, kind), f"open {kind}")
        request = tuple(self.transfer(True, body) for body in messages)
        require(self.lib.rx_end(*self.args, True, False), "request FIN")
        reply = handler(kind, self.peer(True), request)
        # Rejection must propagate through RESET to the requester.
        if reply is None:
            require(self.lib.rx_end(*self.args, False, True), "rejection")
            return None
        result = tuple(self.transfer(False, body) for body in reply)
        require(self.lib.rx_end(*self.args, False, False), "response FIN")
        return result

    def close(self):
        """Drop all streams on the two local link handles."""
        require(self.lib.rx_disconnect(*self.args), "disconnect")


def exercise(lib, left, right):
    """Test flow control and lifecycle independently of any body codec."""
    payload = bytes(range(256)) * 3000

    def serve(kind, peer, request):
        """Require the actual delivered request before offering three bodies."""
        require(kind == 137 and peer == left.key and request == (bytes(34),), "request")
        return payload, b"", b"proof"

    # Keep one UP stream live across multiple CE exchanges.
    with closing(Pair(lib, left, right)) as link:
        require(link.handshake(b"left", b"right") == (b"left", b"right"), "handshake")
        reply = link.call(137, (bytes(34),), serve)
        require(reply == (payload, b"", b"proof"), "large and empty replies")
        require(link.call(141, (bytes(97),), lambda *_: None) is None, "rejection")
        require(link.call(141, (bytes(97),), lambda *_: ()) == (), "clean FIN")
        require(link.transfer(False, b"notice") == b"notice", "persistent stream")
        require(not lib.rx_open(*link.args, 240), "local kind on standard link")


def main():
    """Run the same wire-level scheduling tests through either backend."""
    parser = argparse.ArgumentParser()
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    args = parser.parse_args()
    a, b = fixtures(args.identities, [0, 5])
    genesis = bytes(range(32))
    # Keep loaded bridges in separate directories at each level.
    for level in ("-O0", "-O3"):
        # Release endpoints before discarding their linked artifacts.
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory, ExitStack() as stack:
            out = Path(directory)
            (out / "pair").mkdir()
            image = library(out, args.adapter, level)
            lib = driver(out / "pair", args.adapter, level)
            left = Peer(image, lib, a, [b], genesis)
            stack.callback(left.shutdown)
            right = Peer(image, lib, b, [a], genesis)
            stack.callback(right.shutdown)
            exercise(lib, left, right)
            x = Peer(image, lib, a, [b], genesis, True)
            stack.callback(x.shutdown)
            y = Peer(image, lib, b, [a], genesis, True)
            stack.callback(y.shutdown)
            # Check both directions of protocol isolation on actual links.
            with closing(Pair(lib, x, y)) as link:
                require(not lib.rx_open(*link.args, 141), "standard kind on local link")
                require(link.call(240, (b"fixture",), lambda *_: ()) == (), "local stream")
            print(level, "pair scheduling passed", flush=True)


# Imports do not bind sockets or start runtimes.
if __name__ == "__main__":
    main()
