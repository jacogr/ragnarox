// Copyright (c) 2026, 2027 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Refuse every request. Only the first empty-message Thin call is expected.
#include <stdint.h>
#include <stdlib.h>

static uint64_t attempts;

// Expose a cumulative count so a call during recovery cannot be hidden.
uint64_t rx_attempts(void) {
    return attempts;
}

// Refuse the first VRF and trap on any later attempt or header seal.
uint8_t rx_public_thin(uint8_t index, const uint8_t *domain, uint64_t size,
                       const uint8_t *message, uint64_t length, uint8_t *out) {
    // The pinned positive control owns slot 61 at position two.
    if (index != 2 || length || ++attempts != 1) abort();
    return 0;
}

// A share request is never valid in this fixture.
uint8_t rx_public_beefy(uint8_t index, const uint8_t *message, uint8_t *out) {
    abort();
}

// Fail before deriving any Ed25519 material.
void ED25519_keypair_from_seed(uint8_t *pub, uint8_t *secret, const uint8_t *seed) {
    abort();
}

// Even a direct signing request must fail the process.
int ED25519_sign(uint8_t *sig, const uint8_t *message, uint64_t size, const uint8_t *secret) {
    abort();
}

// Verification parameters come directly from the pinned verifier.
uint8_t rx_public_setup(void) {
    abort();
}

// No listener is available to this bridge.
void *rx_net_bind(const void *config) {
    abort();
}

// Treat any transport work as a test failure.
uint8_t rx_net_call(void *handle, const void *command, void *event) {
    abort();
}

// No connection may even reach shutdown.
void rx_net_shutdown(void **handle) {
    abort();
}
