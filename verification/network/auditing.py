# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Public Tiny audit callbacks. Only the initial tranche is scheduled here."""

import ctypes as c
from pathlib import Path

from reportbranch import HERE, View, bander, digest, ed25519, key, proof, verify, views
from guard import JudgmentGuard


def audit_library(directory, level):
    """Compile the application and selection snapshot readers together."""
    path = directory / "audit"
    path.mkdir()
    modules = ("chain", "network", "assurance", "audit", "guarantee", "work",
               "stf", "types", "codecs", "lib/crypto", "pvm", "erasure", "merkle")
    roots = [x for m in modules for x in ("-I", f"rx-{Path(m).name}={m}")]
    lib = verify.build_library(path, HERE / "auditbranch.xlls", roots + ["-I", f"fixture={HERE}"],
                               level=level, libraries=(bander.build(),))
    # Each call borrows a snapshot and appends its own operation arguments.
    for fn in (lib.rx_claim, lib.rx_status, lib.rx_judge):
        fn.argtypes = [c.POINTER(View), c.c_uint64, c.c_void_p]
        fn.restype = c.c_bool
    return lib


class Auditing:
    """Hold only successful immutable imports, scoped to this local node."""

    def __init__(self, lib, index, local):
        """Share the public judgment guard across branch changes."""
        self.lib, self.index, self.local = lib, index, local
        self.guard = JudgmentGuard()
        self.history = self.prior = self.base = ()
        self.pending = {}
        self.audited = False
        self.parent = b""

    def imported(self, engine, wire):
        """Discard branch-local observations whenever the selected head changes."""
        header = engine.headers[0]
        link = digest(header)
        # Preserve evidence across a repeated notification for the same import.
        if self.parent == link:
            return
        self.pending.clear()
        self.audited = False
        self.base = ()
        slot = int.from_bytes(header[96:100], "little")
        # A discontinuous import cannot inherit another branch's service map.
        if header[:32] != self.parent or slot <= 1:
            self.history = self.prior = ()
        self.parent = link
        # The complete slot-one service map supplies historical replay.
        if slot == 1:
            records = sorted(engine.state.keys() - {key(i) for i in range(1, 17)})
            # Leave work pending on forks without these service records.
            if len(records) == 3:
                self.history = tuple(v for k in records for v in (k, engine.state[k])) + (link, engine.root)
        # Two presence bytes, the original guarantee and the assignment time.
        elif slot == 2 and self.history and self.history[-2] == header[:32]:
            assignment = engine.state[key(10)]
            # Empty sibling branches have no report duty.
            if assignment.startswith(b"\x00\x01"):
                self.prior = (link, engine.state[key(8)], assignment, engine.root)
        # The local engine supplies the actual verified sealer and posterior eta3.
        elif slot == 3 and self.prior and self.prior[0] == header[:32] and engine.accumulated:
            guarantee = self.prior[2][2:-4]
            candidate = (*self.prior, wire, engine.sealer, engine.state[key(6)][96:], guarantee, self.local)
            status = c.create_string_buffer(2)
            # Refuse to expose an incomplete opening even to local selection.
            if not self.lib.rx_status(views(*candidate), len(candidate), status):
                raise ValueError("invalid accepted audit opening")
            self.base = candidate

    def fields(self):
        """Expose the exact replayable selection input, including received bodies."""
        return self.base + tuple(x for pair in self.pending for x in pair)

    def accept(self, kind, body):
        """Only verified distinct statements change the local perspective."""
        pair = bytes([kind]), bytes(body)
        # Repeated transport delivery is idempotent.
        if pair in self.pending:
            return True
        fields = self.fields() + pair
        status = c.create_string_buffer(2)
        # Reject malformed or unrelated statements without mutating the log.
        if not self.base or not self.lib.rx_status(views(*fields), len(fields), status):
            return False
        # A fresh encoding of a known statement must not fill another slot.
        if status.raw[1] > len(self.pending):
            self.pending[pair] = None
        self.audited = bool(status.raw[0])
        return True

    def claim(self):
        """Sign a verified complete initial set using this public fixture identity."""
        fields = self.fields()
        out = c.create_string_buffer(202)
        # The accepted entropy fixes the prover challenge.
        if not self.base or not self.lib.rx_claim(views(*fields, b"", b""), len(fields), out):
            raise ValueError("missing audit challenge")
        vrf = proof(self.index, out.raw[:41])[0]
        # Verify the response before deriving the GP statement.
        if not self.lib.rx_claim(views(*fields, vrf, b""), len(fields), out):
            raise ValueError("unverified draw")
        sig = ed25519(1, out.raw[:79], first=self.index)[1]
        # The local profile sends the entire proof with the signed statement.
        if not self.lib.rx_claim(views(*fields, vrf, sig), len(fields), out):
            raise ValueError("invalid announcement")
        return out.raw

    def judgment(self, bundle):
        """Publish only after a complete positive native historical evaluation."""
        fields = self.fields()
        out = c.create_string_buffer(103)
        # A missing or mismatched bundle is inconclusive.
        if not self.base or not bundle or not self.lib.rx_judge(
                views(*fields, *self.history, bundle, b""), len(fields), out):
            raise ValueError("pending judgment")
        sig = self.guard.sign(self.local, out.raw[:41], lambda msg: ed25519(1, msg, first=self.index))
        # The native verifier repeats execution before releasing the signed vote.
        if not sig or not self.lib.rx_judge(views(*fields, *self.history, bundle, sig), len(fields), out):
            raise ValueError("unverified judgment")
        return out.raw
