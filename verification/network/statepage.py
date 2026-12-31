# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline CE 129 exchange against a pinned Tiny block's parent posterior."""

import argparse
from contextlib import ExitStack, closing
import ctypes as c
from hashlib import blake2b
from pathlib import Path
import tempfile

from adapter import ROOT, View, build_library, fixtures, library, require, view
from pair import Pair, Peer, driver
from verify import Entry, array, load_file, octets, snapshot

HERE = Path(__file__).resolve().parent
Node = c.c_uint8 * 64
LIMIT = 1 << 20


def digest(body):
    """Use the host implementation independently of the xllc verifier."""
    return blake2b(body, digest_size=32).digest()


def trie(rows, prefix, nodes):
    """Record every occupied prefix in an independent binary state trie."""
    # A missing child has no boundary node.
    if not rows:
        return bytes(32)
    # Terminal values use the GP embedded or hashed representation.
    if len(rows) == 1:
        key, value = rows[0]
        # Pin the complete leaf including zero padding.
        if len(value) <= 32:
            node = bytes([128 + len(value)]) + key + value.ljust(32, b"\0")
        # Long values commit to their complete unframed bytes.
        else:
            node = b"\xc0" + key + digest(value)
    # Partition by the next most significant bit, retaining unary branches.
    else:
        mask = 1 << (247 - len(prefix))
        left = [r for r in rows if not int.from_bytes(r[0], "big") & mask]
        right = [r for r in rows if int.from_bytes(r[0], "big") & mask]
        a = trie(left, prefix + "0", nodes)
        b = trie(right, prefix + "1", nodes)
        node = bytes([a[0] & 127]) + a[1:] + b
    nodes[prefix] = node
    return digest(node)


def path(nodes, key):
    """Follow a key through the last occupied prefix, including a divergent leaf."""
    bits = format(int.from_bytes(key, "big"), "0248b")
    return [nodes[bits[:i]] for i in range(249) if bits[:i] in nodes]


def encode(row):
    """Independently encode one pair in the bounded fixture."""
    key, value = row
    size = len(value)
    extra = max(0, (size.bit_length() - 1) // 7)
    require(extra <= 3, "fixture size")
    marker = 256 - (256 >> extra) + (size >> (8 * extra))
    return key + bytes([marker]) + size.to_bytes(4, "little")[:extra] + value


def bridge(out, level):
    """Build the producer and consumer without sharing a state view."""
    lib = build_library(out, HERE / "statepage.xlls", [], level=level)
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_page_layout.argtypes = [size] * 3
    lib.rx_serve.argtypes = [ptr] * 3 + [size] + [ptr] * 4
    lib.rx_check_page.argtypes = [ptr] * 6
    # Ensure only the low result bit crosses the native boundary.
    for fn in (lib.rx_page_layout, lib.rx_serve, lib.rx_check_page):
        fn.restype = c.c_bool
    require(lib.rx_page_layout(c.sizeof(Entry), c.sizeof(Node), c.sizeof(View)), "layout")
    return lib


def exercise(link, peer, lib, target, root, rows, nodes):
    """Check independent page contents through request and response FINs."""
    source = array(rows)
    proof, body = (Node * 497)(), (c.c_uint8 * LIMIT)()

    def serve(kind, sender, messages):
        """The server handles only the delivered request after a clean FIN."""
        require(kind == 129 and sender == peer and len(messages) == 1, "request")
        reply = (View * 2)()
        # The scheduler resets rejected queries.
        if not lib.rx_serve(target, root, source, len(rows), c.byref(view(messages[0])), proof, body, reply):
            return None
        return tuple(c.string_at(x.data, x.size) for x in reply)

    def verify(request, reply):
        """Return the number of authenticated pairs or refuse the page."""
        out, count = (Entry * 32)(), c.c_uint64()
        wire = (View * 2)(*map(view, reply))
        # Neither the source rows nor the expected proof enter this call.
        if not lib.rx_check_page(target, root, c.byref(view(request)), wire, out, c.byref(count)):
            return None
        return count.value

    first = bytes(31)
    last = bytes([255]) * 31
    limit = 24576
    budget = limit.to_bytes(4, "little")
    used = pages = exceptions = 0
    # Continuations start one key beyond the last proved row.
    while used < len(rows):
        request = target + first + last + budget
        reply = link.call(129, (request,), serve)
        require(reply is not None, "page reset")
        n = verify(request, reply)
        require(n and n <= len(rows) - used, "page coverage")
        part = rows[used:used+n]
        end = part[-1][0]
        boundary = dict.fromkeys(path(nodes, first) + path(nodes, end))
        require(reply == (b"".join(boundary), b"".join(map(encode, part))), "independent page")
        # Count both LE32 message lengths in the exception test.
        if sum(map(len, reply)) + 8 > limit:
            require(n == 1, "oversized page")
            exceptions += 1
        tampered = bytes([reply[0][0] ^ 128]) + reply[0][1:]
        require(verify(request, (tampered, reply[1])) is None, "tampered proof")
        used += n
        pages += 1
        # No successor is needed after covering the final fixture row.
        if used < len(rows):
            require(end < last, "continuation after maximum key")
            first = (int.from_bytes(end, "big") + 1).to_bytes(31, "big")
    require((used, pages, exceptions) == (21, 3, 1), "fixture pagination changed")
    gap = target + bytes(62) + budget
    reply = link.call(129, (gap,), serve)
    require(reply == (b"".join(path(nodes, bytes(31))), b"") and verify(gap, reply) == 0, "gap")
    wrong = bytes([target[0] ^ 1]) + gap[1:]
    require(link.call(129, (wrong,), serve) is None, "unknown header")
    return used, pages, exceptions


def main():
    """Use one real public QUIC link and fresh bridges for each optimization level."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    parser.add_argument("--vectors", type=Path, required=True)
    args = parser.parse_args()
    case = load_file(args.vectors, "traces/fallback/00000020.json")
    header = case["block"]["header"]
    target = octets(header["parent"], 32)
    entries, root = snapshot(case["pre_state"])
    rows, nodes = sorted(entries.items()), {}
    require(root == octets(header["parent_state_root"], 32) == trie(rows, "", nodes), "parent root")
    a, b = fixtures(args.identities, [0, 5])
    # Use a synthetic network identifier independent of the requested header.
    for level in ("-O0", "-O3"):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory, ExitStack() as stack:
            out = Path(directory)
            (out / "pair").mkdir()
            (out / "page").mkdir()
            image = library(out, args.adapter, level)
            lib = driver(out / "pair", args.adapter, level)
            page = bridge(out / "page", level)
            left = Peer(image, lib, a, [b], bytes(range(32)))
            stack.callback(left.shutdown)
            right = Peer(image, lib, b, [a], bytes(range(32)))
            stack.callback(right.shutdown)
            with closing(Pair(lib, left, right)) as link:
                print(level, "rows, pages, exceptions", *exercise(link, left.key, page, target, root, rows, nodes))


# No automatic network activity on import.
if __name__ == "__main__":
    main()
