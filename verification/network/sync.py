# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Borrow accepted local history to exchange untrusted block pages."""

from contextlib import closing
import ctypes as c
from pathlib import Path

from adapter import View, U, view, require, build_library
from reportbranch import views
from pair import Pair, LIMIT

HERE = Path(__file__).resolve().parent
HELLO, ANNOUNCE, QUERY, REPLY = range(4)


def build(path, level):
    """Build the UP 0 and CE 128 codec bridge at the selected level."""
    roots = [x for m in ("network", "types", "chain", "codecs") for x in ("-I", f"rx-{m}={m}")]
    lib = build_library(path, HERE / "sync.xlls", roots, level=level)
    ptr = c.c_void_p
    lib.rx_sync.argtypes = [ptr, U, U, U, c.c_uint8, ptr, ptr, ptr]
    lib.rx_hint.argtypes = [c.c_bool, ptr, ptr]
    lib.rx_page.argtypes = [ptr]*4
    # Native rejection cannot be interpreted as a zero-length success.
    for fn in (lib.rx_sync, lib.rx_hint, lib.rx_page):
        fn.restype = c.c_bool
    return lib


class History:
    """One local archive in accepted order, independent of peer claims."""

    def __init__(self, lib):
        """Begin with the configured genesis as the sole finality anchor."""
        self.lib = lib
        self.rows = []
        self.anchor = 0

    def add(self, engine, wire):
        """Append only after signed import and a complete map comparison."""
        self.rows.append((wire, engine.headers[0], engine.root, engine.sealer, engine.accumulated))

    def apply(self, mode, body=b""):
        """Build a message from the single branch before the fork scenario."""
        fields = views(*(v for row in self.rows for v in row))
        buf = c.create_string_buffer(LIMIT)
        length = U(len(buf))
        require(self.lib.rx_sync(fields, len(self.rows), self.anchor, len(self.rows)-1, mode,
                                 c.byref(view(body)), buf, c.byref(length)), f"sync mode {mode}")
        require(length.value <= LIMIT, "oversize sync result")
        return c.string_at(buf, length.value)

    def hint(self, body, hello):
        """Return a possible fetch target without altering local history."""
        buf = c.create_string_buffer(32)
        require(self.lib.rx_hint(hello, c.byref(view(body)), buf), "bad hint")
        return buf.raw

    def page(self, req, body):
        """Copy only complete linked wires while the receive buffer is live."""
        out = (View*16)()
        count = U(len(out))
        source = view(body)
        require(self.lib.rx_page(c.byref(view(req)), c.byref(source), out, c.byref(count)), "page")
        require(count.value <= len(out), "oversize block count")
        return [c.string_at(row.data, row.size) for row in out[:count.value]]

    def serve(self, kind, peer, messages):
        """Refuse an unknown anchor or invalid request with a stream reset."""
        require(kind == 128 and len(peer) == 32 and len(messages) == 1, "block request")
        # A request outside the current path has no eligible response.
        try:
            return (self.apply(REPLY, messages[0]),)
        # Rejection cannot be represented by an empty block sequence.
        except ValueError:
            return None


def fetch(net, receiver, sender, client, server):
    """Use one UP stream and a CE request on the same connection."""
    # The receiver initiates both streams and retains no authority from hints.
    with closing(Pair(net, receiver, sender)) as link:
        hello, other = link.handshake(client.apply(HELLO), server.apply(HELLO))
        server.hint(hello, True)
        leaf = client.hint(other, True)
        tip = client.hint(link.transfer(False, server.apply(ANNOUNCE)), False)
        require(tip == leaf, "unexpected change during handshake")
        req = client.apply(QUERY)
        reply, = link.call(128, (req,), server.serve)
        return tip, client.page(req, reply)
