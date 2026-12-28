#ifndef AWS_CHECKSUMS_TEST_RANDOM_H
#define AWS_CHECKSUMS_TEST_RANDOM_H
/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <stdint.h>

/* Fixed, so that failures are reproducible on every platform. */
#define TEST_RANDOM_SEED 0x5EED0FC0B1E5ULL

/* splitmix64 */
static inline uint64_t test_random_u64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Random value with a random number of significant bits, so that small and huge lengths are equally likely. */
static inline uint64_t test_random_length(uint64_t *state) {
    const uint64_t shift = test_random_u64(state) % 64;
    return test_random_u64(state) >> shift;
}

#endif /* AWS_CHECKSUMS_TEST_RANDOM_H */
