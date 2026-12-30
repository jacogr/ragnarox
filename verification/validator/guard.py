# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Caller-owned guard shared across all views of the public validator harness."""

from threading import Lock


class JudgmentGuard:
    """Reserve each key and report pair before asking the external provider."""

    def __init__(self):
        """Create a single process-local registry for all forks and epochs."""
        self.lock = Lock()
        self.reserved = {}

    def sign(self, key, message, provider):
        """Reject conflicting and concurrent requests, reusing completed signatures."""
        key, message = bytes(key), bytes(message)
        # Bind the complete domain and reject missing or extra digest bytes.
        if len(key) != 32 or message[:-32] not in (b"jam_valid", b"jam_invalid"):
            raise ValueError("invalid judgment request")
        identity = key, message[-32:]
        with self.lock:
            previous = self.reserved.get(identity)
            # An in-flight or uncertain outcome cannot authorize another request.
            if previous is not None:
                original, result = previous
                return result if original == message else None
            self.reserved[identity] = message, None
        # Release the lock during external work. Keep the reservation even if
        # the provider fails, since its signature might already have escaped.
        actual, signature = provider(message)
        # The native verifier still checks the returned signature on acceptance.
        if actual != key or len(signature) != 64:
            raise ValueError("unexpected provider response")
        with self.lock:
            self.reserved[identity] = message, signature
        return signature
