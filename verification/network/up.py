# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise Tiny UP 0 scheduling with public pins and structural header fixtures."""

import argparse
from contextlib import ExitStack
import ctypes as c
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from adapter import (Endpoint, PROTOCOLS, PUMP, ROOT, U, View,
                     build_library, fixtures, library, require, view)
from manager import Node, driver

ACCEPT, DEFER, REJECT = range(3)
HEADER = bytes(96) + b"\1" + bytes(200)


# Bind the event and decision API independently of the connection fixture.
def bridge(path, adapter, level):
    lib = build_library(path, Path(__file__).with_suffix(".xlls"), [], level=level,
                        libraries=(adapter.resolve(),))
    ptr = c.c_void_p
    lib.rx_session_size.restype = U
    lib.rx_sync_size.restype = U
    lib.rx_announce.argtypes = [ptr, ptr]
    lib.rx_announce.restype = U
    # Carry every token at full width through the borrowed-event ABI.
    for name, args in (("embedded", [ptr]), ("snapshot", [ptr]), ("next", [ptr, ptr, U, U] + [ptr]*9),
                       ("hold", [ptr]), ("fetch", [ptr, ptr]), ("pending_page", [ptr, ptr]), ("reply", [ptr, U, ptr]),
                       ("column", [ptr, U, ptr, ptr, ptr]), ("shard", [ptr, ptr, c.c_uint8, ptr]), ("piece", [ptr, U, ptr, ptr]),
                       ("publish", [ptr, ptr, c.c_uint8, ptr]), ("bundle", [ptr, ptr, ptr]), ("answer", [ptr, U, ptr]),
                       ("begin", [ptr, U]), ("state", [ptr, ptr, ptr]), ("serve", [ptr, U]),
                       ("apply", [ptr, U, ptr, U]), ("complete", [ptr]), ("ack", [ptr, U, c.c_uint8])):
        fn = getattr(lib, "rx_" + name)
        fn.argtypes = args
        fn.restype = c.c_bool
    return lib


# Copy the event before giving another operation access to session storage.
def poll(lib, node, now, budget, common=False):
    peer, body, token, hello = View(), View(), U(), c.c_bool()
    kind, response, request = c.c_uint8(), c.c_bool(), View()
    segments, proof = View(), View()
    node.ep.ready(PUMP)
    require(lib.rx_next(node.owner, c.byref(node.ep.owner), now, budget, c.byref(peer),
                        c.byref(body), c.byref(token), c.byref(hello), c.byref(kind), c.byref(response), c.byref(request),
                        c.byref(segments), c.byref(proof)), "session step")
    # Most turns have only transport progress and no message.
    if token.value:
        require(peer.size == 32 and body.size <= 262144, "borrowed span")
        # A requester must receive the same query it sent alongside the checked response.
        if common:
            require(request.size <= {145: 2048, 141: 97, 129: 98}.get(kind.value, 37), "retained request")
            event = (c.string_at(peer.data, peer.size), token.value, kind.value, response.value,
                    c.string_at(request.data, request.size), c.string_at(body.data, body.size))
            # A column needs all three messages, including its empty segment frame.
            if kind.value == 137 and response.value:
                require(segments.size <= 31808 and proof.size <= 394, "column extent")
                return event + (c.string_at(segments.data, segments.size), c.string_at(proof.data, proof.size))
            # The audit response omits segments and includes their root in the proof.
            if kind.value == 138 and response.value:
                require(not segments.size and proof.size <= 427, "shard extent")
                return event + (c.string_at(proof.data, proof.size),)
            require(not segments.size and not proof.size, "unexpected trailing frames")
            return event
        require(kind.value == 0 and 0 < body.size <= 16384, "expected UP 0")
        return (c.string_at(peer.data, peer.size), token.value, hello.value, c.string_at(body.data, body.size))


# Keep an independent expected set for every directed Tiny grid edge.
def exercise(lib, nodes):
    edges = {(node.key, peer.key) for i, node in enumerate(nodes) for j, peer in enumerate(nodes)
             if i != j and (i//2 == j//2 or i%2 == j%2)}
    seen = set()
    retained = {}
    deadline = time.monotonic() + 10
    # Defer every greeting once and compare token and bytes on redelivery.
    while seen != edges:
        require(time.monotonic() < deadline, "greeting deadline")
        # A budget of one forces all polling phases onto separate calls.
        for node in nodes:
            event = poll(lib, node, 100, 1)
            # Other peers must still receive a turn when one has no input.
            if not event:
                continue
            peer, token, hello, body = event
            edge = (node.key, peer)
            require(edge in edges - seen and hello and body == bytes(37), "greeting")
            require(not lib.rx_ack(node.owner, token, 3), "invalid decision")
            # Leave ownership with the network on the first delivery.
            if edge not in retained:
                require(lib.rx_ack(node.owner, token, DEFER), "defer")
                retained[edge] = event
                continue
            require(retained[edge] == event, "changed deferred greeting")
            require(lib.rx_ack(node.owner, token, ACCEPT), "accept")
            require(not lib.rx_ack(node.owner, token, ACCEPT), "double accept")
            seen.add(edge)
    # Stage one exact synthetic accepted header per neighbour.
    for node in nodes:
        require(lib.rx_announce(node.owner, c.byref(view(HEADER))) == 3, "announcement grid")
        require(lib.rx_announce(node.owner, c.byref(view(HEADER))) == 0, "overwrote staged bytes")
    seen.clear()
    deadline = time.monotonic() + 10
    # Each recipient must see every adjacent sender exactly once.
    while seen != edges:
        require(time.monotonic() < deadline, "announcement deadline")
        # Exercise larger budgets while preserving the single-event boundary.
        for node in nodes:
            event = poll(lib, node, 200, 30)
            # Wait for the complete announcement before admitting it.
            if not event:
                continue
            peer, token, hello, body = event
            edge = (node.key, peer)
            require(edge in edges - seen and not hello and body == HEADER + bytes(36), "notice")
            require(lib.rx_ack(node.owner, token, ACCEPT), "accepted notice")
            seen.add(edge)


    # Send malformed headers to one node's neighbours while others make progress.
    broken = nodes[0]
    for node in nodes:
        payload = b"bad" if node is broken else HEADER
        require(lib.rx_announce(node.owner, c.byref(view(payload))) == 3, "second grid")
    restarted = {edge for edge in edges if broken.key in edge}
    healthy = edges - restarted
    greeted, notices = set(), set()
    deadline = time.monotonic() + 10
    # Malformed announcements must never reach the application boundary.
    while greeted != restarted or notices != healthy:
        require(time.monotonic() < deadline, "stream replacement deadline")
        # No stream can prevent delivery from a different neighbour.
        for node in nodes:
            event = poll(lib, node, 300, 30)
            # Other links remain schedulable after a failed parser.
            if not event:
                continue
            peer, token, hello, body = event
            edge = (node.key, peer)
            # Both directions must start again with a fresh greeting.
            if hello:
                require(edge in restarted and body == bytes(37), "unexpected replacement")
                greeted.add(edge)
            # A response to an invalid sender may already be in flight.
            else:
                require(peer != broken.key and body == HEADER + bytes(36), "invalid notice")
                # Only healthy edges are guaranteed delivery during resets.
                if edge in healthy:
                    notices.add(edge)
            require(lib.rx_ack(node.owner, token, ACCEPT), "recovery decision")


    # Keep one delivery deferred across the full timeout and reject a second.
    require(lib.rx_announce(broken.owner, c.byref(view(HEADER))) == 3, "recovered grid")
    received = set()
    retained = None
    deadline = time.monotonic() + 10
    # Hold the decision independently of socket and stream progress.
    while len(received) < 3:
        require(time.monotonic() < deadline, "post-recovery delivery")
        # Each peer makes its own decision for the same announcement.
        for node in nodes:
            event = poll(lib, node, 400, 30)
            # Ignore pending turns while collecting the last three deliveries.
            if not event:
                continue
            peer, token, hello, body = event
            # Rejection may already have caused a fresh greeting.
            if hello:
                require(lib.rx_ack(node.owner, token, ACCEPT), "new greeting")
                continue
            require(peer == broken.key and body == HEADER + bytes(36), "recovered announcement")
            # Redelivery must never change ownership of deferred data.
            if retained is None or retained[0] is node:
                retained = retained or (node, token)
                require(retained == (node, token) and lib.rx_ack(node.owner, token, DEFER), "held token")
            # Let the second peer refuse the body without stalling the third.
            else:
                decision = REJECT if len(received) == 1 else ACCEPT
                require(lib.rx_ack(node.owner, token, decision), "independent decision")
            received.add(node.key)
    owner, token = retained
    # A deferred message expires even if the caller stops pumping its neighbours.
    require(not poll(lib, owner, 5400, 30), "expired token delivered")
    require(not lib.rx_ack(owner.owner, token, ACCEPT), "expired token accepted")


# Use an off-grid pair to prove block requests do not depend on UP 0 adjacency.
def pages(lib, nodes):
    a, b = nodes[0], nodes[3]
    query = bytes(33) + bytes([16, 0, 0, 0])
    wire = HEADER + bytes(7)
    # Expire the deferred UP 0 test clock before starting either request.
    for node in nodes:
        event = poll(lib, node, 5500, 50, True)
        # Recovered streams can already be sending greetings.
        if event:
            require(event[2] == 0 and lib.rx_ack(node.owner, event[1], ACCEPT), "refresh")
    # Simultaneous requests must progress independently on the same connection.
    for node, peer in ((a, b), (b, a)):
        require(lib.rx_fetch(node.owner, c.byref(view(peer.key))), "fetch")
        require(not lib.rx_fetch(node.owner, c.byref(view(peer.key))), "overlap")
    replies = set()
    retained = {}
    deadline = time.monotonic() + 10
    # Reject duplicate deliveries or an event for the wrong endpoint.
    while len(replies) < 2:
        require(time.monotonic() < deadline, "reply deadline")
        # Keep unrelated persistent streams active during the page transfers.
        for node in nodes:
            event = poll(lib, node, 5500, 50, True)
            # Other nodes still receive a turn when a response is incomplete.
            if not event:
                continue
            peer, token, kind, response, request, body = event
            # Stream resets during the preceding phase can still be settling.
            if kind == 0:
                require(lib.rx_ack(node.owner, token, ACCEPT), "greeting")
                continue
            require(kind == 128 and {node.key, peer} == {a.key, b.key}, "wrong kind or peer")
            identity = node.key, token
            # Both queries and responses retain exact bytes across deferral.
            if identity not in retained:
                require(lib.rx_ack(node.owner, token, DEFER), "defer CE")
                retained[identity] = event
                continue
            require(retained[identity] == event, "changed deferred CE")
            # A response is usable only after the clean FIN and structural checks.
            if response:
                require(request == query and body == wire and node.key not in replies, "reply bytes")
                require(lib.rx_ack(node.owner, token, ACCEPT), "accepted")
                replies.add(node.key)
            # An inbound request is answered from a synthetic accepted chain.
            else:
                require(body == query and not request, "request")
                require(not lib.rx_ack(node.owner, token, ACCEPT), "unanswered")
                require(lib.rx_reply(node.owner, token, c.byref(view(wire))), "reply")
                require(not lib.rx_reply(node.owner, token, c.byref(view(wire))), "double reply")


    # Release both completed exchanges before provoking a wrong-parent reply.
    target = c.byref(view(b.key))
    for node in (a, b):
        require(not poll(lib, node, 5500, 50, True), "duplicate page")
    consecutive(lib, a, b, nodes[4], query, wire)
    require(lib.rx_fetch(a.owner, target), "second fetch")
    deadline = time.monotonic() + 10
    sent = False
    # Change only the parent field in the responder's synthetic archive.
    while lib.rx_pending_page(a.owner, target):
        require(time.monotonic() < deadline, "wrong-parent deadline")
        require(not poll(lib, a, 5500, 50, True), "unrelated block exposed")
        incoming = poll(lib, b, 5500, 50, True)
        # Supply the bad page once, after receiving the request FIN.
        if incoming:
            require(not sent and incoming[2] == 128 and incoming[5] == query, "unexpected retry")
            bad = b"\1" + wire[1:]
            require(lib.rx_reply(b.owner, incoming[1], c.byref(view(bad))), "unrelated reply")
            sent = True
    require(sent, "missing wrong-parent response")
    state_pages(lib, a, b, target)
    bundles(lib, a, b, target)
    publications(lib, a, b, target, 145)
    publications(lib, a, b, target, 141)
    columns(lib, a, b, target)
    pieces(lib, a, b, target)
    # Withhold the other endpoint until the new request expires.
    require(lib.rx_fetch(a.owner, target), "retry after malformed page")
    require(not poll(lib, a, 5500, 50, True), "unexpected immediate page")
    require(not poll(lib, a, 10500, 50, True), "late page")
    require(not lib.rx_pending_page(a.owner, target), "fetch timeout")


# Send opaque frames on real sockets. Check authenticated custody separately.
def columns(lib, a, b, target):
    request = bytes(range(34))
    require(not lib.rx_shard(a.owner, target, 137, c.byref(view(request[:-1]))), "short shard request")
    # Include the no-export shape and independent transport limits.
    for frames in ((bytes(90), b"", b"p"*99), (bytes(262144), b"s"*31808, b"t"*394)):
        require(lib.rx_shard(a.owner, target, 137, c.byref(view(request))), "column query")
        deadline = time.monotonic() + 10
        served = received = False
        # The server must stage every frame before consumption of its token.
        while lib.rx_pending_page(a.owner, target):
            require(time.monotonic() < deadline, "column deadline")
            incoming = poll(lib, b, 5500, 50, True)
            # Bind the decision to the expected peer and exact request.
            if incoming:
                require(not served and incoming[0] == a.key and incoming[2:] == (137, False, b"", request), "request")
                token = incoming[1]
                # Refuse each invalid extent without sending any partial reply.
                for bad in ((b"", b"", b""), (b"x", bytes(31809), b""), (b"x", b"", bytes(395))):
                    require(not lib.rx_column(b.owner, token, *(c.byref(view(x)) for x in bad)), "column limit")
                require(lib.rx_column(b.owner, token, *(c.byref(view(x)) for x in frames)), "column reply")
                served = True
            response = poll(lib, a, 5500, 50, True)
            # All three bodies must remain intact until the caller decides.
            if response:
                require(not received and response[0] == b.key and response[2:] == (137, True, request, *frames), "frames")
                require(lib.rx_ack(a.owner, response[1], ACCEPT), "column release")
                received = True
        require(served and received, "column delivery")


# Send opaque frames on real sockets. Check authenticated custody separately.
def pieces(lib, a, b, target):
    request = bytes(range(34))
    require(not lib.rx_shard(a.owner, target, 138, c.byref(view(request[:-1]))), "short shard request")
    # Include the small audit shape and independent transport limits.
    for frames in ((bytes(90), b"p"*132), (bytes(262144), b"t"*427)):
        require(lib.rx_shard(a.owner, target, 138, c.byref(view(request))), "audit shard query")
        deadline = time.monotonic() + 10
        served = received = False
        # The server must stage every frame before consumption of its token.
        while lib.rx_pending_page(a.owner, target):
            require(time.monotonic() < deadline, "audit shard deadline")
            incoming = poll(lib, b, 5500, 50, True)
            # Bind the decision to the expected peer and exact request.
            if incoming:
                require(not served and incoming[0] == a.key and incoming[2:] == (138, False, b"", request), "request")
                token = incoming[1]
                # Refuse each invalid extent without sending any partial reply.
                for bad in ((b"", bytes(33)), (b"x", bytes(32)), (b"x", bytes(428))):
                    require(not lib.rx_piece(b.owner, token, *(c.byref(view(x)) for x in bad)), "audit shard limit")
                require(lib.rx_piece(b.owner, token, *(c.byref(view(x)) for x in frames)), "audit shard reply")
                served = True
            response = poll(lib, a, 5500, 50, True)
            # Both bodies must remain intact until the caller decides.
            if response:
                require(not received and response[0] == b.key and response[2:] == (138, True, request, *frames), "frames")
                require(lib.rx_ack(a.owner, response[1], ACCEPT), "audit shard release")
                received = True
        require(served and received, "audit shard delivery")


# Preserve an identical publication across a remote refusal and a successful retry.
def publications(lib, a, b, target, kind):
    size, limit = (97, 97) if kind == 141 else (103, 2048)
    require(not lib.rx_publish(a.owner, target, kind, c.byref(view(bytes(96 if kind == 141 else 0)))), "short publication")
    require(not lib.rx_publish(a.owner, target, kind, c.byref(view(bytes(limit + 1)))), "long publication")
    # The maximum-size synthetic batch also exercises partial transport operations.
    for body, decision in ((bytes(size), REJECT), (bytes(size), ACCEPT), ((bytes(range(256))*8)[:limit], ACCEPT)):
        require(lib.rx_publish(a.owner, target, kind, c.byref(view(body))), "publication")
        require(not lib.rx_fetch(a.owner, target), "publication slot")
        deadline = time.monotonic() + 10
        held = None
        decided = confirmed = False
        # A local write cannot complete the operation while admission is deferred.
        while lib.rx_pending_page(a.owner, target):
            require(time.monotonic() < deadline, "publication deadline")
            incoming = poll(lib, b, 5500, 50, True)
            # Bind the decision to the expected peer and exact request.
            if incoming:
                require(not decided and incoming[0] == a.key and incoming[2:] == (kind, False, b"", body), "publication")
                token = incoming[1]
                # Defer once, checking both the original token and payload on redelivery.
                if held is None:
                    held = token
                    require(lib.rx_ack(b.owner, token, DEFER), "defer publication")
                # Only the original token may resolve a deferral.
                else:
                    require(held == token and lib.rx_ack(b.owner, token, decision), "publication decision")
                    require(not lib.rx_ack(b.owner, token, decision), "spent decision")
                    decided = True
            response = poll(lib, a, 5500, 50, True)
            # A refusal must retire without a response event.
            if response:
                require(decided and not confirmed and decision == ACCEPT, "unexpected FIN")
                require(response[0] == b.key and response[2:] == (kind, True, body, b""), "receipt")
                require(lib.rx_ack(a.owner, response[1], ACCEPT), "receipt release")
                confirmed = True
        require(decided and confirmed == (decision == ACCEPT), "publication result")


# Check exact transport bytes, shared slots and reset on an unavailable bundle.
def bundles(lib, a, b, target):
    root = bytes(range(32))
    require(not lib.rx_bundle(a.owner, target, c.byref(view(root[:-1]))), "short root")
    require(not lib.rx_bundle(a.owner, target, c.byref(view(root + b"x"))), "long root")
    # Reject the first request. Reuse the same peer for a full-size reply and a small one.
    for body in (None, bytes(range(256)) * 1024, b"z" * 265):
        require(lib.rx_bundle(a.owner, target, c.byref(view(root))), "bundle query")
        require(not lib.rx_fetch(a.owner, target), "shared bundle slot")
        deadline = time.monotonic() + 10
        served = False
        received = None
        # Both endpoints must complete the original exchange before reusing its storage.
        while lib.rx_pending_page(a.owner, target):
            require(time.monotonic() < deadline, "bundle deadline")
            incoming = poll(lib, b, 5500, 50, True)
            # A request without an admitted source must receive a reset.
            if incoming:
                require(not served and incoming[0] == a.key and incoming[2:] == (147, False, b"", root), "root")
                token = incoming[1]
                require(not lib.rx_ack(b.owner, token, ACCEPT), "bare bundle acceptance")
                # Simulate a guarantor with no available bundle.
                if body is None:
                    require(lib.rx_ack(b.owner, token, REJECT), "unavailable")
                # Rejected staging attempts cannot consume the live token.
                else:
                    require(not lib.rx_answer(b.owner, token, c.byref(view(b""))), "empty bundle")
                    require(not lib.rx_answer(b.owner, token, c.byref(view(bytes(262145)))), "oversize bundle")
                    require(lib.rx_answer(b.owner, token, c.byref(view(body))), "bundle reply")
                    require(not lib.rx_answer(b.owner, token, c.byref(view(body))), "spent bundle token")
                served = True
            response = poll(lib, a, 5500, 50, True)
            # Require one complete response matching the retained request and peer.
            if response:
                require(received is None and response[0] == b.key and response[2:] == (147, True, root, body), "bundle")
                received = response[5]
                require(lib.rx_ack(a.owner, response[1], ACCEPT), "bundle release")
        require(served and received == body, "bundle delivery")


# Interrupt a traversal, invalidate a second and restart to verified completion.
def state_pages(lib, a, b, target):
    storage = U * ((lib.rx_sync_size() + 7) // 8)
    # Keep one partial owner solely to challenge a later continuation token.
    replacement = storage()
    require(lib.rx_begin(replacement, 18), "replacement traversal")
    # Advance revision 18 once so its second query matches the later revision 17 continuation.
    for revisions in ((18,), (17,), (17, 18), (17, 17, 17)):
        cursor = replacement if revisions == (18,) else storage()
        # Two separate rows and a final empty suffix establish full coverage.
        for index, rev in enumerate(revisions):
            require(lib.rx_state(a.owner, target, cursor), "state query")
            require(not lib.rx_fetch(a.owner, target), "shared request bound")
            deadline = time.monotonic() + 10
            query = None
            # A request and both reply frames must complete on the same link.
            while True:
                require(time.monotonic() < deadline, f"state deadline at page {index}")
                incoming = poll(lib, b, 5500, 50, True)
                # The view must be released before the next provider call.
                if incoming:
                    require(incoming[0] == a.key and incoming[2:5] == (129, False, b"") and query is None, "state request")
                    query = incoming[5]
                    require(len(query) == 98 and query[0] == 42, "target")
                    require(lib.rx_serve(b.owner, incoming[1]), "serve")
                reply = poll(lib, a, 5500, 50, True)
                # A partially delivered page cannot be applied.
                if not reply:
                    continue
                require(reply[0] == b.key and reply[2:5] == (129, True, query), "state response")
                require(len(reply[5]) == (32, 35, 0)[index], "pair extent")
                token = reply[1]
                require(not lib.rx_ack(a.owner, token, ACCEPT), "unchecked state acceptance")
                # A replacement cursor produces the same first wire at a different revision.
                if index == 0 and rev == 17:
                    fresh = storage()
                    require(lib.rx_begin(fresh, 18), "replacement cursor")
                    before = bytes(fresh)
                    require(not lib.rx_apply(a.owner, token, fresh, 18), "replacement revision")
                    require(not lib.rx_apply(a.owner, token, fresh, 17), "replacement cursor")
                    require(bytes(fresh) == before, "replacement cursor changed")
                # Even a partially staged replacement must remain byte-for-byte unchanged.
                if index == 1:
                    before = bytes(replacement)
                    require(not lib.rx_apply(a.owner, token, replacement, 18), "replacement continuation")
                    require(bytes(replacement) == before, "replacement staging changed")
                # Only the original revision can consume the retained token.
                current = rev == revisions[0]
                before = bytes(cursor)
                require(lib.rx_apply(a.owner, token, cursor, rev) == current, "revision")
                # A stale local target must not invalidate the original cursor either.
                if not current:
                    require(bytes(cursor) == before, "stale target changed staging")
                require(lib.rx_ack(a.owner, token, REJECT) == (not current), "spent state token")
                require(lib.rx_complete(cursor) == (index == 2), "publication")
                break
            # Retire the transfer before requesting the next range.
            for node in (a, b):
                require(not poll(lib, node, 5500, 50, True), "duplicate state page")
# Ask again as soon as FIN arrives, even if delivery acknowledgment is in flight.
def consecutive(lib, a, b, other, query, wire):
    target = c.byref(view(b.key))
    tokens = set()
    waiting = 0
    # Leave one request deferred while a different peer completes its exchange.
    for index in range(5):
        require(lib.rx_fetch(a.owner, target), "next fetch")
        deadline = time.monotonic() + 10
        sent = False
        held = None
        independent = False
        # The same client can ask another authenticated peer without waiting.
        if index == 2:
            require(lib.rx_fetch(a.owner, c.byref(view(other.key))), "parallel fetch")
        # No sleeps or extra pump rounds between successive pages.
        while lib.rx_pending_page(a.owner, target):
            require(time.monotonic() < deadline, "consecutive page deadline")
            # Hold delivery polling through at least one full candidate turn.
            if (index == 0 and sent or index == 1) and waiting < 2:
                waiting += lib.rx_hold(b.owner)
                incoming = poll(lib, b, 5500, 1, True)
            # Resume regular polling once the candidate survived a full turn.
            else:
                incoming = poll(lib, b, 5500, 50, True)
            # Each request gets a unique token which can survive deferral.
            if incoming:
                require(incoming[0] == a.key and incoming[2:] == (128, False, b"", query), "next request")
                token = incoming[1]
                # Cancel the deferred request only after independent progress.
                if index == 2:
                    require(held in (None, token), "changed token")
                    held = token
                    require(lib.rx_ack(b.owner, token, REJECT if independent else DEFER), "defer or cancel")
                    sent = independent
                # Every other request returns exactly one full wire.
                else:
                    require(not sent and token not in tokens, "duplicate request")
                    tokens.add(token)
                    require(lib.rx_reply(b.owner, token, c.byref(view(wire))), "next reply")
                    sent = True
            # Hold back the other response until the first request is deferred.
            if held and not independent:
                request = poll(lib, other, 5500, 50, True)
                # Recovered announcement streams may share this link.
                if request and request[2] == 0:
                    require(lib.rx_ack(other.owner, request[1], ACCEPT), "parallel greeting")
                # Serve the independent fetch while the original request remains deferred.
                elif request:
                    require(request[0] == a.key and request[2:] == (128, False, b"", query), "parallel request")
                    require(lib.rx_reply(other.owner, request[1], c.byref(view(wire))), "parallel reply")
            reply = poll(lib, a, 5500, 50, True)
            # Consume only the expected peer's one response.
            if reply:
                expected = other if index == 2 else b
                require(reply[0] == expected.key and reply[2:] == (128, True, query, wire), "consecutive reply")
                require(not independent and lib.rx_ack(a.owner, reply[1], ACCEPT), "duplicate response")
                independent = True
        require(sent and independent, "lost request or response")
        # The second request had to wait for the first delivery.
        if index == 1:
            require(waiting == 2, "missing delayed acknowledgment")
        # A canceled request cannot be revived by reusing its token.
        if held:
            require(not lib.rx_reply(b.owner, held, c.byref(view(wire))), "canceled reply")


# Run against the same real provider at both optimization levels.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    args = parser.parse_args()
    records = fixtures(args.identities, range(6))
    # Each run owns fresh sockets and session memory.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT / "build") as directory, ExitStack() as stack:
            path = Path(directory)
            image = library(path, args.adapter, level)
            (path / "manager").mkdir()
            (path / "up").mkdir()
            mgr = driver(path / "manager", args.adapter, level)
            lib = bridge(path / "up", args.adapter, level)
            endpoints = []
            # Bind every ephemeral listener before pinning metadata.
            for own in records:
                ep = Endpoint(image, own, [r for r in records if r != own], PROTOCOLS[:1])
                stack.callback(ep.shutdown)
                endpoints.append(ep)
            ports = {r[0]: ep.port for r, ep in zip(records, endpoints)}
            # Check the embedded address before sharing the fixture initializer.
            size = lib.rx_session_size()
            require(size >= mgr.rx_manager_size() and lib.rx_embedded((U*((size+7)//8))()), "manager layout")
            nodes = []
            # Initialize each embedded manager and its own snapshot.
            for ep, key in zip(endpoints, ports):
                node = Node(mgr, ep, key, ports, size)
                require(node.roster([list(ports)]*3, 100) and lib.rx_snapshot(node.owner), "session init")
                nodes.append(node)
            exercise(lib, nodes)
            pages(lib, nodes)
            print(level, "UP 0, CE 128, CE 129, CE 137, CE 138, CE 141, CE 145 and CE 147 sessions passed", flush=True)


# Do not open listeners on import.
if __name__ == "__main__":
    main()
