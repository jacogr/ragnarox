# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Expected storage operations at every cold boundary in the structural fork."""

from fork_archive import GENESIS, catalog, imports, seal
from packing import tree
from prefix import le
from restart import digest

SIGNER = b"0123456789abcdefghijklmnopqrstuv"
LEFT_ROOT = tree({bytes(31): b"left"})[0]
# Public judgment and assurance vectors from the audit and assurance tests.
PUBLIC = bytes.fromhex("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c")
YES = bytes.fromhex("4bded3a389440ac363aea8a9e078798a476e6f99762c406d33be090c2a31d197"
                    "6d24ea4e9679cfce6073c6777281ebc9a59f76ef3e4ca2d79e02e4524693d507")
AVAILABLE = bytes.fromhex("9e3c71dd2abf096674471fa99348961eeb8dec4ab17996117fc398b20eec93fa"
                          "8bf5ab1c0c46660752fdb560eac5d56898d6333a2b6c5637e6a0898a8360830a")


def reservation(key, binding, reply=b""):
    """Only a successful completion replaces an earlier reservation."""
    return key, seal(b"RXR1" + key + binding + reply), bool(reply)


def proposal(left, slot, revision, request, signer=SIGNER, reply=b""):
    """Bind the signing request to the exact selected left head."""
    key = b"P" + signer + slot.to_bytes(4, "little")
    return reservation(key, le(revision) + left + LEFT_ROOT + request, reply)


def selection(revision, best, final, eligible=True, observed=0):
    """Update just the catalog for a new selection."""
    return b"M", catalog(4, revision, best, eligible, final, observed), True


def observation(index, received, block, data, best, final, revision, advance=False):
    """Chronological evidence and its reverse lookup share a transaction."""
    ops = [(b"T", seal(le(received)), True)] if advance else []
    key = b"E" + le(index)
    body = block + bytes([4 if index == 3 else 1]) + data
    reverse = b"J" + digest(body)
    return ops + [(key, seal(key + le(received) + body), False),
                  (reverse, seal(reverse + le(index)), False),
                  selection(revision, best, final, False, index + 1)]


def activate(epoch, number):
    """The first selector is inserted and subsequent activations replace it."""
    authority = b"1" * 32 if epoch else b"0" * 32
    return [(b"F", seal(b"RXGF1" + GENESIS + le(epoch) + le(number) + authority), bool(epoch or number > 1))]


def vote(revision, phase, *, signer=b"1" * 32, number=1, epoch=0, complete=False, repeated=False):
    """An identical completion refreshes only the high water mark."""
    cursor = le(epoch) + le(number) + bytes([phase])
    key = b"G" + signer + cursor
    water = b"W" + signer
    authority = b"1" * 32 if epoch else b"0" * 32
    intent = GENESIS + authority + b"2" * 32
    rows = [] if repeated else [reservation(key, intent, b"3" * 64 if complete else b"")]
    return rows + [(water, seal(water + cursor + le(revision) + bytes([complete])), True)]


def history():
    """Yield only committed prefixes in the order the fixture closes its owner."""
    txs, (_, left, right, third) = imports(b"left", third=True)
    txs.append([(b"T", seal(le(500)), True)])
    yield list(txs)
    # Exercise selection rollback and the return to identical heads at a new revision.
    for revision, (best, final, eligible) in enumerate((
            (right, GENESIS, True), (third, GENESIS, True), (third, left, True),
            (left, left, False), (left, left, True), (left, left, False), (left, left, True)), 5):
        txs.append([selection(revision, best, final, eligible)])
    wire = left + LEFT_ROOT + bytes(32) + bytes([3]) + bytes(207) + bytes([1])
    request = digest(wire[:201])
    txs.append([proposal(left, 3, 11, request, b"1" + SIGNER[1:])])
    yield list(txs)
    txs.append([proposal(left, 3, 11, request)])
    yield list(txs)
    txs.append([proposal(left, 3, 11, request, reply=wire)])
    yield list(txs)
    txs.append([selection(12, third, left)])
    txs.append(observation(0, 650, right, b"positive", third, left, 13, True))
    yield list(txs)
    txs.append(observation(1, 650, right, b"negative", third, left, 14))
    txs.append(observation(2, 650, left, b"negative", third, left, 15))
    txs.append([selection(16, third, left, observed=3)])
    txs.append(observation(3, 651, third, b"negative", third, left, 17, True))
    txs.append([selection(18, left, left, observed=4)])
    report = bytes([9]) + bytes(31)
    judgment = b"V" + PUBLIC + report, digest(b"jam_valid" + report)
    assurance = b"A" + PUBLIC + bytes(32), digest(b"jam_available" + digest(bytes(33)))
    txs.append([reservation(*judgment)])
    yield list(txs)
    txs.extend([[reservation(*judgment, YES)], [reservation(*assurance)], [reservation(*assurance, AVAILABLE)]])
    yield list(txs)
    txs.extend([activate(0, 1), vote(18, 1)])
    yield list(txs)
    txs.extend([vote(18, 1, complete=True), vote(18, 1, complete=True, repeated=True), vote(18, 2)])
    # Changing the revision invalidates delayed replies even when the head is restored.
    for revision in range(19, 22):
        txs.append([selection(revision, left, left, revision != 20, 4)])
    txs.extend([vote(21, 0, signer=b"2" * 32), vote(21, 1, signer=b"2" * 32), activate(0, 9)])
    yield list(txs)
    txs.extend([vote(21, 1, number=9), activate(1, 1)])
    yield list(txs)
    txs.append(vote(21, 1, epoch=1))
    yield list(txs)
