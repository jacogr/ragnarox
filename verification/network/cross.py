# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Pair two local transport implementations through separate xllc bridges."""

import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from adapter import (ACCEPT, CLOSED, DIAL, ERROR, LINK, PROTOCOLS, ROOT, SENT, STOP,
                     Endpoint, ed25519, exchange, fixtures, library, require, wait)
from identities import body, certificate, dns

CAPABILITIES = {"sent": SENT, "stop": STOP}


def endpoint(stack, backend, own, peers, names):
    """Retain the owner until every successful and failed operation finishes."""
    image, missing = backend
    node = Endpoint(image, own, peers, names, unsupported=missing)
    stack.callback(node.shutdown)
    return node


# Distinguish exact leaf pinning from a public key comparison.
def reissued(record, index):
    """Keep the signing key and canonical name while changing the leaf serial."""
    key, secret, original = record
    message = body(key, index + 2, [dns(key)])
    public, signature = ed25519(1, message, first=index)
    leaf = certificate(message, signature)
    require(public == key and leaf != original, "reissued certificate")
    return key, secret, leaf


def refuse(client, server, identities, fault):
    """Vary exactly one of server identity, client identity and protocol."""
    a, b, other, new_a, new_b = identities
    offered = (b"jamnp-s/1/89abcdef",) if fault == "protocol" else PROTOCOLS
    # Replace one pin at a time with an unrelated key or a reissued leaf.
    expected = {"server": other, "server leaf": new_b}.get(fault, b)
    allowed = {"client": other, "client leaf": new_a}.get(fault, a)
    checking_client = fault in ("client", "client leaf")
    with ExitStack() as stack:
        left = endpoint(stack, client, a, [expected], offered)
        right = endpoint(stack, server, b, [allowed], PROTOCOLS)
        accept = right.ready(ACCEPT)
        dial = left.ready(DIAL, right.port, 0, expected[0])
        # Only the verifying endpoint can decide failure in mutual TLS.
        def handshake():
            """Drive both lazy handshake tasks even when checking only one result."""
            outbound = left.call(LINK, dial)
            inbound = right.call(LINK, accept)
            # Check the endpoint responsible for authenticating the altered identity.
            return inbound if checking_client else outbound

        event = wait(left, right, handshake)
        require(event.status in (ERROR, CLOSED), f"accepted wrong {fault}")
        # The first terminal poll must retire the failed handshake handle.
        verifier, handle = (right, accept) if checking_client else (left, dial)
        require(verifier.call(LINK, handle).status == ERROR, f"retained failed {fault} handle")


def pair(client, server, identities):
    """Reuse the sockets with reversed roles after a complete exchange."""
    a, b = identities[:2]
    with ExitStack() as stack:
        left = endpoint(stack, client, a, [b], PROTOCOLS)
        right = endpoint(stack, server, b, [a], PROTOCOLS[::-1])
        exchange(left, right, a, b)
        exchange(right, left, b, a)
    # Check authentication and negotiation independently in both directions.
    for source, target in ((client, server), (server, client)):
        # Fresh endpoints isolate failed TLS state from every positive case.
        for fault in ("client", "server", "client leaf", "server leaf", "protocol"):
            refuse(source, target, identities, fault)


def main():
    """Always require the full ABI from the baseline implementation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("identities", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--unsupported", choices=CAPABILITIES, action="append", default=[])
    args = parser.parse_args()
    # Do not let a partial run weaken the baseline or masquerade as interoperability.
    if args.candidate is None and args.unsupported:
        parser.error("--unsupported requires --candidate")
    # Two names for the same shared object are still one backend.
    if args.candidate and args.baseline.samefile(args.candidate):
        parser.error("use distinct libraries or omit --candidate")
    identities = fixtures(args.identities, [0, 1022, 1])
    # Reuse the same alternate leaves across directions and optimization levels.
    identities.extend([reissued(identities[0], 0), reissued(identities[1], 1022)])
    missing = {CAPABILITIES[item] for item in args.unsupported}
    # Rebuild distinct bridges per optimization level and backend.
    for level in ("-O0", "-O3"):
        with TemporaryDirectory(dir=ROOT / "build") as directory:
            path = Path(directory)
            base = (library(path, args.baseline, level), set())
            pair(base, base, identities)
            print(level, "baseline passed", flush=True)
            # A single implementation establishes only the reference run.
            if args.candidate is None:
                continue
            other = path / "candidate"
            other.mkdir()
            candidate = (library(other, args.candidate, level), missing)
            pair(candidate, candidate, identities)
            pair(base, candidate, identities)
            # Always name incomplete operations even if all other checks succeeded.
            if missing:
                print(level, "partial candidate and mixed checks, unsupported", sorted(set(args.unsupported)))
            # The strict path requires the full contract and both dial directions.
            else:
                print(level, "candidate and mixed checks passed")


# Importing this driver must not open endpoints.
if __name__ == "__main__":
    main()
