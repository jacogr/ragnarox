# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent structural Tiny fork and native journal encodings."""

from hashlib import sha256
import os

from packing import tree
from payload import natural
from prefix import le, tip
from publication import operation
from restart import PROFILE, digest

# This structural fork has a zero Tiny header and no signing authority.
GENESIS = digest(bytes(297))


def identity():
    """Give each private store an independent instance and full-mode Tiny identity."""
    return os.urandom(32) + GENESIS + sha256(PROFILE).digest() + bytes(1)


def seal(body):
    """Append the archive checksum."""
    return body + digest(body)


def field(value):
    """Frame each variable-length value, including the empty sibling value."""
    return natural(len(value)) + value


def catalog(count, revision, best, eligible, finalized=GENESIS):
    """Bind the selected and finalized targets to a specific catalog revision."""
    return seal(b"RXM1" + PROFILE + le(count) + le(revision) + le(0)
                + GENESIS + best + finalized + bytes([eligible]))


def imports(left):
    """Build the three import transactions and ordered targets without native code."""
    transactions, targets = [], []
    # The genesis clock and immutable block, link and index precede the catalog upsert.
    for slot, value in enumerate((b"genesis", left, b"right")):
        root = tree({bytes(31): value})[0]
        # Genesis has neither a transition sealer nor an extrinsic suffix.
        if slot == 0:
            prior = root
            header = wire = bytes(297)
            sealer = b""
            changes = [(b"T", seal(le(0)))]
        # Both signed prefixes reference genesis and its posterior, never each other.
        else:
            header = GENESIS + prior + bytes(32) + bytes([slot]) + bytes(200)
            wire = header + bytes(8)
            sealer = b"0123456789abcdefghijklmnopqrstuv"
            changes = []
        target = digest(header)
        targets.append(target)
        record = seal(b"RXB1" + PROFILE[:8] + target + root + field(wire) + field(sealer)
                      + field(b"") + le(1) + bytes(31) + field(value))
        index = b"I" + le(slot)
        changes.extend([(b"B" + target, record), (b"H" + target, seal(root + record[-32:] + header)),
                        (index, seal(index + target)), (b"M", catalog(slot + 1, slot + 1, GENESIS, slot == 0))])
        transactions.append([(key, value, key == b"M") for key, value in changes])
    return transactions, targets


def journal(store_id, transactions):
    """Derive the full native byte stream, receipt and latest values from a script."""
    head = tip(store_id, 0, 0, bytes(32), b"")
    log, rows = bytearray(), {}
    # Only the previous expected header can authorize the next generation.
    for number, changes in enumerate(transactions, 1):
        payload = b"".join(operation(*change) for change in changes)
        head = tip(store_id, number, len(log) + len(head) + len(payload), head[-32:], payload)
        log.extend(head + payload)
        rows.update((key, value) for key, value, replace in changes)
    return head, rows, bytes(log)
