// Copyright (c) 2026 ragnarox contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

// Use a single monotonic time base for both transport and wake deadlines.
static inline uint64_t fixture_now_ns(void) {
#ifdef __APPLE__
  // Darwin exposes uptime directly in nanoseconds.
  return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
  // Convert POSIX monotonic timestamps to the same units.
  struct timespec t;
  // A failed clock read leaves no valid deadline for a bounded wait.
  if (clock_gettime(CLOCK_MONOTONIC, &t))
    abort();
  return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
#endif
}
