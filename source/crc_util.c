/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */
#include <aws/checksums/private/crc_util.h>

/* Isolates the least significant set bit. Returns 0 for x == 0. */
static inline uint64_t s_lsb_mask(uint64_t x) {
    return x & (~x + 1);
}

uint64_t aws_checksums_multiply_mod_p_reflected(uint64_t poly, uint64_t hi_bit, uint64_t a, uint64_t b) {

    if (!a || !b) {
        return 0;
    }
    /* Choose the factor with the most trailing zero bits so the loop can exit soonest */
    bool swap = s_lsb_mask(b) > s_lsb_mask(a);
    uint64_t x = swap ? b : a;
    uint64_t y = swap ? a : b;
    uint64_t product = 0;
    /* Loop through the bits in the x factor, highest first, until there are no more bits set */
    while (x) {
        /* Every iteration doubles the y factor using a right shift (it's bit-reflected), and if that shifts out a set
         * bit (the field degree bit) reduces by the field polynomial. Branchless, since the bit is unpredictable. */
        y = (y >> 1) ^ (poly & (0 - (y & 1)));

        product ^= (x & hi_bit) ? y : 0;
        x &= ~hi_bit;

        /* Advance to test the next lowest bit in x */
        hi_bit >>= 1;
    }
    return product;
}
