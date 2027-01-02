# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent structural Tiny fork and native journal encodings."""

from hashlib import sha256
import os

from packing import tree
from payload import natural
from prefix import le, tip
from publication import operation
from restart import PROFILE, digest, read_native_stopped, require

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


def catalog(count, revision, best, eligible, finalized=GENESIS, observed=0):
    """Bind the selected and finalized targets to a specific catalog revision."""
    return seal(b"RXM1" + PROFILE + le(count) + le(revision) + le(observed)
                + GENESIS + best + finalized + bytes([eligible]))


def imports(left, *, third=False):
    """Encode genesis, two siblings and an optional fourth block descending from left."""
    transactions, targets = [], []
    values = (b"genesis", left, b"right") + ((b"third",) if third else ())
    # The genesis clock and immutable block, link and index precede the catalog upsert.
    for slot, value in enumerate(values):
        root = tree({bytes(31): value})[0]
        # Genesis has neither a transition sealer nor an extrinsic suffix.
        if slot == 0:
            prior = root
            header = wire = bytes(297)
            sealer = b""
            changes = [(b"T", seal(le(0)))]
        # History also imports a child of left with a distinct extrinsic suffix.
        elif slot == 3:
            header = targets[1] + tree({bytes(31): left})[0] + bytes(32) + bytes([slot]) + bytes(200)
            wire = header + bytes(7) + bytes([1])
            sealer = b"0123456789abcdefghijklmnopqrstuv"
            changes = []
        # Both siblings reference genesis and its posterior, never each other.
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


def damage(path, store_id, txs, key, replacement):
    """Write a separate valid journal with exactly one logical difference."""
    edits = []
    last = max(i for i, tx in enumerate(txs) if any(k == key for k, _, _ in tx))
    # Remove all revisions of an absent key to avoid exposing a predecessor.
    for index, tx in enumerate(txs):
        changes = []
        # Preserve every unrelated byte, including operation flags and order.
        for k, v, replace in tx:
            # An absent entry must not reappear from a previous version.
            if k == key and replacement is None:
                continue
            # Replace only the last committed version.
            if k == key and index == last:
                v = replacement
            changes.append((k, v, replace))
        # Native publication omits transactions emptied by the deletion.
        if changes:
            edits.append(changes)
    head, rows, log = journal(store_id, edits)
    _, expected, _ = journal(store_id, txs)
    # Check the final map independently of the scripted edits.
    if replacement is None:
        del expected[key]
    # Substitutions must leave all other entries intact.
    else:
        expected[key] = replacement
    require(rows == expected, "damage scope")
    path.mkdir()
    db = path / "db"
    db.mkdir()
    (db / "lock").touch()
    (db / "tip").write_bytes(head)
    (db / "log").write_bytes(log)
    require(read_native_stopped(path, store_id=store_id, trusted_tip=head) == rows, key)
    return edits
