# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public Tiny local distribution after durable finality, including restart."""

import ctypes as c
import subprocess
from time import monotonic_ns

from reportbranch import ROOT, View, digest, views

PROVIDER = ROOT / "build/bls/release/examples/public"


def le(index):
    """Match the fixture's fixed two-byte position."""
    return index.to_bytes(2, "little")


def enrollment(genesis):
    """Enroll the configured public roster independently of received packets."""
    request = b"".join(le(i) + b"jam_beefy" + bytes(32) for i in range(6))
    result = subprocess.check_output([PROVIDER], input=request, timeout=5)
    # No partial roster may be pinned as a complete fixture.
    if len(result) != 368 * 6:
        raise ValueError("invalid enrollment response")
    records = [result[i:i + 368] for i in range(0, len(result), 368)]
    keys = [r[:144] for r in records]
    roster = digest(b"RXBR1" + b"".join(keys))
    manifest = b"RXBE1" + genesis + roster + le(6) + b"".join(
        le(i) + r[:144] + r[256:] for i, r in enumerate(records))
    return keys, digest(manifest), manifest


class EvidenceFlow:
    """One serialized writer and verified packet set per local node."""

    def __init__(self, consensus):
        """Start the cursor at the configured genesis even after a restart."""
        self.node = consensus
        lib = consensus.lib
        ptr, size = c.c_void_p, c.c_uint64
        lib.rx_provider_size.argtypes = []
        lib.rx_provider_size.restype = size
        lib.rx_provider.argtypes = [ptr, ptr, c.c_uint8, size, c.POINTER(View), size, size, ptr]
        lib.rx_provider.restype = size
        lib.rx_evidence.argtypes = [ptr, c.c_uint8, c.POINTER(View), size, ptr]
        lib.rx_evidence.restype = c.c_bool
        self.local = (size * ((lib.rx_provider_size() + 7) // 8))()
        self.genesis = bytes(consensus.genesis)
        self.cursor = self.genesis
        keys, self.pin, self.manifest = enrollment(self.genesis)
        self.key = keys[consensus.index]
        self.predecessors = {}
        self.shares = {}
        self.groups = {}

    def _provider(self, op, after, token=0, reply=b""):
        """Request native inspection, reservation, completion or fresh release."""
        # A previous coordinator may still have callbacks after restart.
        if self.node.obj is None:
            raise ValueError("closed coordinator")
        fields = views(self.genesis, after, self.key, reply)
        output = c.create_string_buffer(290)
        result = self.node.lib.rx_provider(self.node.obj, self.local, op, self.node.index,
                                           fields, token, monotonic_ns() // 10**6, output)
        return result, output.raw

    def _release(self, after):
        """Only issue a packet reread from a completed durable reservation."""
        length, data = self._provider(3, after)
        # A missing read must not implicitly grant a signing right.
        if length == 290:
            return data
        token, data = self._provider(1, after)
        # A pending reservation or stale journal leaves this target unavailable.
        if not token:
            raise ValueError("BEEFY reservation denied")
        reply = b""
        # Always deliver a response to the gate, including timeout.
        try:
            result = subprocess.check_output([PROVIDER], input=le(self.node.index) + data[:41], timeout=5)
            # Verify the external provider returned the configured identity.
            if len(result) == 368 and result[:144] == self.key:
                reply = result[144:256]
        # Never leave the native channel waiting on a failed callback.
        finally:
            ok, _ = self._provider(2, after, token, reply)
        # Failed callbacks leave the reservation unavailable.
        if not ok:
            raise ValueError("BEEFY completion denied")
        length, data = self._provider(3, after)
        # A concurrent head change can invalidate even a complete signature.
        if length != 290:
            raise ValueError("BEEFY release denied")
        return data

    def activate(self):
        """Process each new finalized posterior once in journal order."""
        activated = []
        # The checked journal distinguishes completion from refusal.
        while True:
            status, data = self._provider(0, self.cursor)
            # No additional finalized target exists.
            if status == 1:
                return tuple(activated)
            # Never skip a target on failed finality replay.
            if status != 32:
                raise ValueError("unverified finality segment")
            target = data[:32]
            packet = self._release(self.cursor)
            # Match the checked release to the exact inspected position.
            if packet[37:69] != target or target in self.predecessors:
                raise ValueError("inconsistent BEEFY target")
            self.predecessors[target] = self.cursor
            self.cursor = target
            self.shares[target] = {}
            self.groups[target] = {}
            activated.append(target)

    def _check(self, kind, after, packets):
        """Rebuild the finalized posterior for intake or group construction."""
        # Never pass a retired coordinator through the native reference.
        if self.node.obj is None:
            return None
        out = c.create_string_buffer(236)
        args = views(self.genesis, after, self.pin, self.manifest, *packets)
        # Failed verification exposes neither bytes nor positions.
        if not self.node.lib.rx_evidence(self.node.obj, kind, args, len(packets), out):
            return None
        return out.raw[:224 + 2 * len(packets)]

    def request(self, kind, peer, *, target=None):
        """Release one local share or a checked aggregate for a selected block."""
        target = self.cursor if target is None else target
        # A caller cannot reopen a missing or unfinalized target by naming it.
        if target not in self.predecessors:
            raise ValueError("unavailable target")
        after = self.predecessors[target]
        # A repeat publication rereads the completed durable reservation.
        if kind == 244:
            return (self._release(after),)
        # Combine only distinct authenticated individual positions.
        if kind == 245:
            shares = self.shares[target]
            packet = self._check(0, after, [shares[i] for i in sorted(shares)])
            # A group needs a nonempty, fully verified enrollment.
            if packet:
                return (packet,)
        raise ValueError("unavailable evidence")

    def handle(self, kind, peer, bodies):
        """Receive a complete local stream. The authenticated peer may relay."""
        # Reject the wrong direction or message count before any local lookup.
        if kind not in (244, 245) or len(bodies) != 1:
            return None
        # Check Tiny packet bounds and the selected stream before journal replay.
        body, = bodies
        # The stream kind selects the sole permitted packet format.
        if kind == 244:
            # An individual carries exactly one position and a double signature.
            if len(body) != 290 or body[:5] != b"RXBI1":
                return None
        # A group carries one to six positions and one aggregate signature.
        elif not 226 <= len(body) <= 236 or body[:5] != b"RXBG1":
            return None
        packet = bytes(body)
        target = packet[37:69]
        after = self.predecessors.get(target)
        # The wire hash is only a lookup hint until the native replay succeeds.
        if after is None or self._check(kind, after, [packet]) is None:
            return None
        count = int.from_bytes(packet[174:176], "little")
        positions = tuple(int.from_bytes(packet[i:i + 2], "little") for i in range(176, 176 + 2 * count, 2))
        # Never merge overlapping aggregate coverage.
        if kind == 244:
            self.shares[target].setdefault(positions[0], packet)
        # Each aggregate represents only its stated set of signers.
        else:
            self.groups[target].setdefault(positions, packet)
        return ()

    def receive(self, kind, peer, request, replies):
        """Both local streams finish without a response message."""
        return kind in (244, 245) and len(request) == 1 and not replies
