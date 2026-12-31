# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Loopback conformance through the same xllc boundary for either backend."""

import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[1:1] = [str(ROOT / "verification" / d) for d in ("trie", "validator")]
from verify import build_library
from edkeys import ed25519

U = c.c_uint64
Key = c.c_ubyte * 32
PORT, PUMP, ACCEPT, DIAL, LINK, OPEN, INCOMING, STREAM, SEND, RECEIVE, SENT, FINISH, RESET, STOP, CLOSE = range(15)
ERROR, PENDING, READY, CONNECTED, OPENED, DATA, FIN, RESET_BY_PEER, STOPPED, CLOSED, ACK = range(11)
PROTOCOLS = (b"jamnp-s/1/01234567", b"jamnp-s/1/01234567/builder")


class View(c.Structure):
    """Pointer and element count with storage kept alive by ctypes."""

    _fields_ = [("data", c.c_void_p), ("size", U)]


class Identity(c.Structure):
    """One exact pinned leaf and its authenticated raw key."""

    _fields_ = [("key", Key), ("cert", View)]


class Config(c.Structure):
    """A fixed test endpoint configuration."""

    _fields_ = [("port", U), ("own", Identity), ("secret", View), ("peers", View), ("protocols", View)]


class Command(c.Structure):
    """No buffer remains borrowed after dispatch."""

    _fields_ = [("op", U), ("handle", U), ("arg", U), ("src", View), ("dst", View)]


class Event(c.Structure):
    """Result metadata copied by value."""

    _fields_ = [("status", U), ("value", U), ("initiator", U), ("key", Key)]


def require(ok, label):
    """Keep checks enabled under optimized Python."""
    # Fail immediately on a status or data mismatch.
    if not ok:
        raise ValueError(label)


def view(data):
    """Preserve the exact extent, including interior zeros."""
    # Materialize immutable inputs as owned byte buffers.
    if isinstance(data, bytes):
        data = (c.c_ubyte * len(data)).from_buffer_copy(data)
    return View(c.cast(data, c.c_void_p), len(data))


def fixtures(generator, indices):
    """Match the certificate generator to the public JAM test positions."""
    raw = subprocess.check_output([generator, *map(str, indices)])
    result = []
    # Each public record contains three LE16-prefixed byte ranges.
    for index in indices:
        fields = []
        # Check lengths independently of the transport.
        for _ in range(3):
            n = int.from_bytes(raw[:2], "little")
            require(0 < n <= len(raw)-2, "short test field")
            fields.append(raw[2:2+n])
            raw = raw[2+n:]
        require(fields[0] == ed25519(1, b"", first=index)[0], "fixture identity")
        result.append(fields)
    require(not raw, "extra fixture bytes")
    return result


def library(out, adapter, level):
    """Build the same bridge separately for each shared library."""
    image = build_library(out, HERE / "adapter.xlls", ["-I", "rx-network=network"],
                          level=level, libraries=(adapter.resolve(),))
    # Verify the four public structures before passing any addresses.
    for name, args in (("layout", [U]*4), ("bind", [c.c_void_p]*2),
                       ("call", [c.c_void_p]*3), ("shutdown", [c.c_void_p])):
        fn = getattr(image, "rx_test_" + name)
        fn.argtypes = args
        fn.restype = c.c_bool
    require(image.rx_test_layout(*map(c.sizeof, (c.c_void_p, Config, Command, Event))), "native layout")
    return image


def config(own, peers, protocols):
    """Construct independent buffers that expire immediately after binding."""
    pins = (Identity * len(peers))(*(Identity(Key.from_buffer_copy(k), view(cert)) for k, _, cert in peers))
    names = (View * len(protocols))(*map(view, protocols))
    key, secret, cert = own
    return Config(0, Identity(Key.from_buffer_copy(key), view(cert)), view(secret), view(pins), view(names))


class Endpoint:
    """Expose one synchronous endpoint per independent adapter instance."""

    def __init__(self, image, own, peers, protocols=PROTOCOLS, *, unsupported=frozenset()):
        """Bind an ephemeral IPv6 loopback port."""
        require(set(unsupported) <= {SENT, STOP}, "unknown capability")
        self.unsupported = frozenset(unsupported)
        self.image = image
        self.owner = c.c_void_p()
        cfg = config(own, peers, protocols)
        require(image.rx_test_bind(c.byref(self.owner), c.byref(cfg)), "bind")
        require(not image.rx_test_bind(c.byref(self.owner), c.byref(cfg)), "duplicate bind")
        self.port = self.ready(PORT)
        require(0 < self.port <= 65535, "ephemeral port")

    def call(self, op, handle=0, arg=0, src=b"", dst=None):
        """Return one event including an explicit error on refusal."""
        cmd = Command(op, handle, arg, view(src), View() if dst is None else view(dst))
        event = Event()
        ok = self.image.rx_test_call(c.byref(self.owner), c.byref(cmd), c.byref(event))
        require(ok == bool(event.status), "inconsistent status")
        return event

    def ready(self, op, *args):
        """Require one completed control operation."""
        event = self.call(op, *args)
        require(event.status == READY, f"control {op} returned {event.status}")
        return event.value

    def shutdown(self):
        """Retire the endpoint including pending operations."""
        require(self.image.rx_test_shutdown(c.byref(self.owner)), "shutdown")
        require(not self.owner.value and self.call(PORT).status == ERROR, "stale endpoint")


def wait(left, right, action):
    """Share one deadline across all endpoint and handle polls."""
    deadline = time.monotonic() + 5
    # Zero-wait pumping must advance both endpoints.
    while time.monotonic() < deadline:
        left.ready(PUMP)
        right.ready(PUMP)
        event = action()
        # Pending always consumes zero bytes.
        if event.status != PENDING:
            return event
        require(event.value == 0, "progress on pending")
    raise TimeoutError("loopback progress")


def exchange(left, right, a, b):
    """Exercise ALPN mapping, stream identity and bounded partial transfers."""
    accept = right.ready(ACCEPT)
    dial = left.ready(DIAL, right.port, 1, b[0])

    def both():
        """Poll each retained handshake at most once per cycle."""
        x, y = left.call(LINK, dial), right.call(LINK, accept)
        # One handshake may complete before the other.
        if PENDING in (x.status, y.status):
            return Event(PENDING)
        require(x.status == y.status == CONNECTED, "connect")
        require((bytes(x.key), bytes(y.key)) == (b[0], a[0]), "authenticated identity")
        require((x.initiator, y.initiator, x.value, y.value) == (1, 0, 1, 0), "ALPN mapping")
        return x

    wait(left, right, both)
    # Leave a stream unread until the sender experiences backpressure.
    blocked = left.ready(OPEN, dial)
    unread = right.ready(INCOMING, accept)
    require(wait(left, right, lambda: left.call(STREAM, blocked)).status == OPENED, "slow open")
    chunk = bytes(16384)
    total = 0
    # Guard the fixture against an unbounded implementation.
    while total < 8 * 1024 * 1024:
        left.ready(PUMP)
        right.ready(PUMP)
        event = left.call(SEND, blocked, src=chunk)
        # A blocked write retains its entire input.
        if event.status == PENDING:
            require(event.value == 0, "pending write consumed bytes")
            break
        require(event.status == DATA and 0 < event.value <= len(chunk), "slow write")
        total += event.value
    require(0 < total < 8 * 1024 * 1024, "missing backpressure")
    require(wait(left, right, lambda: right.call(STREAM, unread)).status == OPENED, "slow accept")
    # Keep both slow handles live while the next stream completes.
    outgoing = left.ready(OPEN, dial)
    incoming = right.ready(INCOMING, accept)
    stream = wait(left, right, lambda: left.call(STREAM, outgoing))
    require(stream.status == OPENED, "open")
    require(right.call(STREAM, incoming).status == PENDING, "phantom data")
    payload = bytes(range(256))*257
    sent = 0
    recovered = bytearray()
    buf = (c.c_ubyte * 997)()
    other = None
    deadline = time.monotonic() + 5
    # Interleave both directions even when a backend buffers less than a frame.
    while True:
        require(time.monotonic() < deadline, "transfer deadline")
        left.ready(PUMP)
        right.ready(PUMP)
        # Keep the unaccepted suffix until the backend reports progress.
        if sent < len(payload):
            e = left.call(SEND, outgoing, src=payload[sent:])
            # A pending send cannot take ownership of any bytes.
            if e.status == PENDING:
                require(e.value == 0, "pending send count")
            # A positive count advances exactly one prefix.
            else:
                require(e.status == DATA and 0 < e.value <= min(16384, len(payload)-sent), "send prefix")
                sent += e.value
                # Signal FIN once after the last accepted byte.
                if sent == len(payload):
                    # An open writing half cannot yet have a terminal acknowledgment.
                    expected = ERROR if SENT in left.unsupported else PENDING
                    poll = left.call(SENT, outgoing)
                    require(poll.status == expected, "premature acknowledgment")
                    # An unfinished transfer reports no progress on this poll.
                    if expected == PENDING:
                        require(poll.value == 0, "progress before FIN")
                    left.ready(FINISH, outgoing)
        # Stream identity becomes available with the first data.
        if other is None:
            e = right.call(STREAM, incoming)
            # Continue pumping the same pending accept.
            if e.status == PENDING:
                continue
            require(e.status == OPENED and e.value == stream.value, "stream identity")
            other = e
        e = right.call(RECEIVE, incoming, dst=buf)
        # FIN alone terminates a clean transfer.
        if e.status == FIN:
            break
        # A pending receive must leave the recovered prefix unchanged.
        if e.status == PENDING:
            require(e.value == 0, "pending read count")
            continue
        require(e.status == DATA and 0 < e.value <= len(buf), "read prefix")
        recovered.extend(buf[:e.value])
    require(recovered == payload, "byte sequence")
    # A backend lacking acknowledgment must explicitly refuse the poll.
    if SENT in left.unsupported:
        require(left.call(SENT, outgoing).status == ERROR, "unsupported acknowledgment")
    # Successful local transmission alone cannot imply peer delivery.
    else:
        require(wait(left, right, lambda: left.call(SENT, outgoing)).status == ACK, "delivery")
    left.ready(RESET, blocked, 19)
    # Probe cancellation separately from the reset sent by the other endpoint.
    if STOP in right.unsupported:
        require(right.call(STOP, unread, 20).status == ERROR, "unsupported cancellation")
    # Full adapters must consume the explicit application code.
    else:
        right.ready(STOP, unread, 20)
    left.ready(CLOSE, blocked)
    right.ready(CLOSE, unread)
    right.ready(RESET, incoming, 456)
    e = wait(left, right, lambda: left.call(RECEIVE, outgoing, dst=buf))
    require((e.status, e.value) == (RESET_BY_PEER, 456), "reset code")
    # Both sides must retain terminal states across extra polls.
    again = left.call(RECEIVE, outgoing, dst=buf)
    require((again.status, again.value) == (RESET_BY_PEER, 456), "lost reset")
    require(right.call(SENT, incoming).status == ERROR, "false acknowledgement")
    require(left.call(SEND, outgoing, src=b"!").status == ERROR, "post-FIN write")
    left.ready(CLOSE, outgoing)
    right.ready(CLOSE, incoming)
    # A peer-initiated stream can carry cancellation independently.
    tx = right.ready(OPEN, accept)
    rx = left.ready(INCOMING, dial)
    require(wait(left, right, lambda: right.call(STREAM, tx)).status == OPENED, "reverse open")
    sent_back = wait(left, right, lambda: right.call(SEND, tx, src=b"q"))
    require((sent_back.status, sent_back.value) == (DATA, 1), "reverse write")
    require(wait(left, right, lambda: left.call(STREAM, rx)).status == OPENED, "reverse accept")
    require(left.call(STOP, rx, 1 << 62).status == ERROR, "oversized stop code")
    # Unsupported stop must leave the received byte available.
    if STOP in left.unsupported:
        require(left.call(STOP, rx, 7).status == ERROR, "unsupported stop")
        data = wait(left, right, lambda: left.call(RECEIVE, rx, dst=buf))
        require((data.status, data.value, buf[0]) == (DATA, 1, ord("q")), "discarded input")
    # A successful stop terminates only this reading direction.
    else:
        left.ready(STOP, rx, 7)
        require(left.call(RECEIVE, rx, dst=buf).status == ERROR, "false FIN")
        # A partial implementation must not claim acknowledgment after a stop.
        if SENT in right.unsupported:
            require(right.call(SENT, tx).status == ERROR, "false stop acknowledgment")

            def stopped():
                """Allow in-flight writes until the peer stop reaches the sender."""
                result = right.call(SEND, tx, src=b"q")
                # A successful write can precede receipt of the cancellation.
                if result.status == DATA:
                    require(result.value == 1, "post-stop prefix")
                    return Event(PENDING)
                return result

            event = wait(left, right, stopped)
            require((event.status, event.value) == (STOPPED, 7), "stop on send")
        # Preserve the exact cancellation code across repeated polls.
        else:
            event = wait(left, right, lambda: right.call(SENT, tx))
            require((event.status, event.value) == (STOPPED, 7), "stop code")
            again = right.call(SENT, tx)
            require((again.status, again.value) == (STOPPED, 7), "lost stop")
    # Both successful cancellation and explicit refusal must preserve writes.
    written = wait(left, right, lambda: left.call(SEND, rx, src=b"r"))
    require((written.status, written.value) == (DATA, 1), "reverse response")
    left.ready(FINISH, rx)
    data = wait(left, right, lambda: right.call(RECEIVE, tx, dst=buf))
    require((data.status, data.value, buf[0]) == (DATA, 1, ord("r")), "lost reverse response")
    require(wait(left, right, lambda: right.call(RECEIVE, tx, dst=buf)).status == FIN, "reverse FIN")
    left.ready(CLOSE, dial)
    require(left.call(STREAM, rx).status == ERROR, "stale child")
    right.ready(CLOSE, accept)


def main():
    """Run the same wire-independent fixture at both optimization levels."""
    parser = argparse.ArgumentParser()
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    options = parser.parse_args()
    a, b = fixtures(options.identities, [0, 1022])
    # Keep every generated object in an isolated build directory.
    for level in ("-O0", "-O3"):
        # Each bridge links one backend at one optimization level.
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            image = library(Path(directory), options.adapter, level)
            # Reject a key detached from its certificate before any I/O.
            invalid = [config(a, [(a[0], b[1], b[2])], PROTOCOLS),
                       config(a, [(b[0], b[1], b"bad DER")], PROTOCOLS),
                       config(a, [b], (b"",)), config(a, [b], ())]
            # None of these configurations may publish an endpoint.
            for bad in invalid:
                owner = c.c_void_p()
                require(not image.rx_test_bind(c.byref(owner), c.byref(bad)), "invalid configuration")
                require(not owner.value, "leaked endpoint")
            left = Endpoint(image, a, [b])
            right = Endpoint(image, b, [a], PROTOCOLS[::-1])
            # Reuse both sockets across two complete connection lifetimes.
            try:
                exchange(left, right, a, b)
                exchange(right, left, b, a)
            # Even an assertion failure must release both runtimes.
            finally:
                right.shutdown()
                left.shutdown()
            print(level, "adapter conformance passed", flush=True)


# Importing the fixture never starts networking.
if __name__ == "__main__":
    main()
