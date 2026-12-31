# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Per-node application callbacks for the configured public report branch."""

import ctypes as c
from pathlib import Path

from reportbranch import HERE, ROOT, View, digest, ed25519, key, verify, views
from auditing import Auditing, audit_library


def application(directory: Path, level: str, n: int, index: int, db: Path):
    """Build a separate native bridge and local transcript for each node."""
    # Do not alias an existing loaded bridge at the same path.
    path = directory / "delivery"
    path.mkdir()
    modules = ("storage", "chain", "network", "assurance", "work", "stf",
               "types", "codecs", "lib/crypto", "pvm", "erasure", "merkle")
    roots = [x for m in modules for x in ("-I", f"rx-{Path(m).name}={m}")]
    lib = verify.build_library(path, HERE / "delivery.xlls", roots, level=level,
                               libraries=(ROOT / "build/storage/sqlite3.o",))
    fields = c.POINTER(View)
    lib.rx_delivery.argtypes = [c.c_bool, c.c_uint8, fields, c.c_void_p]
    lib.rx_delivery.restype = c.c_uint64
    lib.rx_issue.argtypes = [c.c_bool, fields, c.c_void_p]
    lib.rx_issue.restype = c.c_bool
    lib.rx_collect.argtypes = [c.c_bool, fields, c.c_uint64, c.c_void_p]
    lib.rx_collect.restype = c.c_bool
    lib.rx_recover.argtypes = lib.rx_collect.argtypes
    lib.rx_recover.restype = c.c_bool
    lib.rx_direct.argtypes = [c.c_uint8, fields, c.c_void_p]
    lib.rx_direct.restype = c.c_bool
    lib.audit = audit_library(directory, level) if n == 6 else None
    return Application(lib, n, index, db)


class Application:
    """The node controller supplies only successful imports and completed streams."""

    def __init__(self, lib, n, index, db):
        """Keep public identity, durable archive and transcript node-local."""
        # Reject unconfigured identities before requesting public fixture keys.
        if n not in (6, 1023) or not 0 <= index < n:
            raise ValueError("unconfigured test identity")
        self.lib, self.full, self.index = lib, n == 1023, index
        self.local = ed25519(1, b"", first=index)[0]
        self.author = ed25519(1, b"", first=3)[0]
        self.audit = Auditing(lib.audit, index, self.local) if lib.audit else None
        self.direct = None
        self.file = bytes(db.resolve()) + bytes(1)
        self.head = self.assignment = ()
        self.bundle = b""
        self.transcript = {}
        self.shards = {}
        self.recovered = None

    def produced(self, bundle):
        """Retain the guarantor's own no-export work package."""
        self.bundle = bytes(bundle)

    def imported(self, engine, wire):
        """Scope issuance to the selected parent and keep its column for audits."""
        header = engine.headers[0]
        # The controller must supply the exact accepted wire for this snapshot.
        if not wire.startswith(header):
            raise ValueError("wire does not match the imported head")
        # Reconstruct the local audit opening only for the Tiny workload.
        if self.audit:
            self.audit.imported(engine, wire)
        slot = int.from_bytes(header[96:100], "little")
        link = digest(header)
        # Repeated notifications of the same head preserve admitted messages.
        if self.head and self.head[0] == link:
            return
        self.transcript.clear()
        self.head = ()
        # Only the slot-two branch in this fixture carries the assignment.
        if slot == 2:
            self.direct = None
            self.shards.clear()
            self.recovered = None
            self.head = (link, engine.state[key(8)], engine.state[key(10)])
            self.assignment = self.head
        # A reorganization outside this branch retires the serving view.
        elif not (slot == 3 and self.assignment and self.assignment[0] == header[:32]):
            self.direct = None
            self.shards.clear()
            self.recovered = None
            self.assignment = ()

    def _delivery(self, action, peer, *messages):
        """A zero native result means the transport must reset this stream."""
        # Historical custody can answer audits after issuance ends.
        snapshot = self.assignment if action in (3, 4) else self.head
        # No request or response may choose a new local assignment.
        if not snapshot:
            return None
        args = views(*snapshot, self.file, self.local, peer, *messages)
        out = c.create_string_buffer(1024)
        n = self.lib.rx_delivery(self.full, action, args, out)
        return out.raw[:n] if 0 < n <= len(out) else None

    def _issue(self):
        """Reopen durable custody on both sides of public fixture signing."""
        out = c.create_string_buffer(139)
        args = (*self.head, self.file, self.local)
        # An absent duty must not trigger signing.
        if not self.head or not self.lib.rx_issue(self.full, views(*args, b""), out):
            raise ValueError("no held column")
        message = out.raw[:45]
        expected = b"jam_available" + digest(self.head[0] + bytes([2]) + bytes(42 if self.full else 0))
        # Bind the external provider to this parent and core one.
        if message != expected:
            raise ValueError("unexpected assurance payload")
        signature = ed25519(1, message, first=self.index)[1]
        # A stale or corrupted store can no longer authorize publication.
        if not self.lib.rx_issue(self.full, views(*args, signature), out):
            raise ValueError("assurance no longer valid")
        return out.raw[:139 if self.full else 97]

    def observations(self):
        """Pass the exact snapshot fields to the native chain selector."""
        return self.audit.fields() if self.audit else ()

    @property
    def audited(self):
        """Expose the current positive quorum result for the report branch."""
        return bool(self.audit and self.audit.audited)

    def _direct(self, action, peer, *messages):
        """Bind a CE 147 exchange to the signer and imported assignment."""
        # Direct audit requests require a live availability event.
        if not self.assignment or not self.observations():
            return None
        out = c.create_string_buffer(32)
        args = views(*self.assignment, self.local, peer, *messages)
        # Both endpoints check the root and complete package before use.
        if not self.lib.rx_direct(action, args, out):
            return None
        return out.raw if action == 0 else messages[-1]

    def request(self, kind, peer):
        """Prepare exact request bodies before the dispatcher adds framing."""
        # The local profile separates initial additions from standard judgments.
        if kind == 240 and self.audit:
            return (self.audit.claim(),)
        # No signed judgment is generated for a missing bundle.
        if kind == 145 and self.audit:
            return (self.audit.judgment(self.recovered or self.direct),)
        # Request the exact committed bundle from an original guarantor.
        if kind == 147:
            root = self._direct(0, peer)
            # Refuse a peer outside the accepted guarantee.
            if root:
                return (root,)
        # Assurances flow to the scheduled author.
        if kind == 141 and peer == self.author:
            return (self._issue(),)
        # Prepare a single request from the historical owner position.
        if kind in (137, 138):
            body = self._delivery(0 if kind == 137 else 3, peer)
            # Do not create a stream unless authorized for this role.
            if body:
                return (body,)
        raise ValueError("unavailable application request")

    def _collect(self, extra=()):
        """Replay the bounded transcript before publishing any new entry."""
        fields = [v for pair in self.transcript.items() for v in pair]
        out = c.create_string_buffer(111509)
        # The extra pair can be a duplicate or conflict with a retained vote.
        if not self.head or not self.lib.rx_collect(
                self.full, views(*self.head, *fields, *extra), (len(fields) + len(extra)) // 2, out):
            return None
        return out.raw

    def assurances(self):
        """Return checked extrinsic rows in validator order."""
        raw = self._collect()
        # Never publish a partial or stale inbox.
        if raw is None:
            raise ValueError("no current inbox")
        n = len(self.transcript)
        start = 1 if n < 128 else 2
        width = 109 if self.full else 67
        return tuple(raw[i:i + width] for i in range(start, start + n * width, width))

    def handle(self, kind, peer, bodies):
        """Admit only complete requests after FIN, returning None on rejection."""
        # All supported streams carry exactly one request message.
        if len(bodies) != 1:
            return None
        body, = bodies
        # The connection authenticates the forwarder. The body identifies the signer.
        if kind in (145, 240) and self.audit:
            return () if self.audit.accept(kind, body) else None
        # A local bundle must match the requested historical erasure root.
        if kind == 147:
            data = self._direct(1, peer, body, self.bundle)
            return (data,) if data else None
        # A complete assurance has no reply body.
        if kind == 141:
            # Keep the first accepted body across conflicting deliveries.
            if self.local != self.author or self._collect((peer, body)) is None:
                return None
            self.transcript.setdefault(bytes(peer), bytes(body))
            return ()
        # A distribution includes the explicit empty segment message.
        if kind == 137:
            reply = self._delivery(1, peer, body, self.bundle)
        # A fresh audit proof is generated from the reopened column.
        elif kind == 138:
            reply = self._delivery(4, peer, body)
        # The caller resets unsupported streams.
        else:
            return None
        # A failed native response never publishes partial bytes.
        if not reply:
            return None
        end = 2 + int.from_bytes(reply[:2], "little")
        return (reply[2:end], b"", reply[end:]) if kind == 137 else (reply[2:end], reply[end:])

    def receive(self, kind, peer, request, replies):
        """Commit a completed, proven column or reject the entire response."""
        # No interrupted or incomplete stream can cause a durable attachment.
        if len(request) != 1:
            return False
        # Distribution requires all three bodies, even with no exported rows.
        if kind == 137 and len(replies) == 3:
            return bool(self._delivery(2, peer, *request, *replies))
        # Keep one verified proof per historical owner until reconstruction.
        if kind == 138 and len(replies) == 2 and self.assignment:
            row = tuple(map(bytes, (*request, *replies)))
            # Repeated delivery cannot increase coverage.
            if peer in self.shards:
                return self.shards[peer] == row
            fields = [v for k, values in self.shards.items() for v in (k, *values)]
            out = c.create_string_buffer(265)
            args = views(*self.assignment, *fields, peer, *row)
            # Verify the outstanding request, proof and threshold result before retention.
            if not self.lib.rx_recover(self.full, args, len(self.shards) + 1, out):
                return False
            self.shards[bytes(peer)] = row
            # This fixed roster uses three Tiny or 342 Full originals.
            if len(self.shards) == (342 if self.full else 3):
                self.recovered = out.raw
            return True
        # A successful direct fetch still requires complete historical execution.
        if kind == 147 and len(replies) == 1:
            bundle = self._direct(2, peer, *request, *replies)
            # Reject the entire result without replacing earlier evidence.
            if not bundle:
                return False
            self.direct = bytes(bundle)
            return True
        return (kind in (145, 240) or (kind == 141 and peer == self.author)) and not replies
