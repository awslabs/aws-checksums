#ifndef AWS_CHECKSUMS_PRIVATE_CRC_ARM_PMULL_H
#define AWS_CHECKSUMS_PRIVATE_CRC_ARM_PMULL_H
/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

/* Helpers shared by the ARM pmull implementations. Only include from files compiled with AWS_ARMv8_1_FLAG. */

#include <arm_neon.h>
#include <stdint.h>

// Load a poly64x2_t neon register from a uint64_t pointer
#define load_p64(uint64_t_ptr) vreinterpretq_p64_u64(vld1q_u64((uint64_t_ptr)))
// Carryless multiply the lower 64-bit halves of two poly64x2_t neon registers
#define pmull_lo(a, b)                                                                                                 \
    (vreinterpretq_p64_p128(vmull_p64((poly64_t)vreinterpretq_p128_p64(a), (poly64_t)vreinterpretq_p128_p64(b))))
// Carryless multiply the upper 64-bit halves of two poly64x2_t neon registers
#define pmull_hi(a, b) (vreinterpretq_p64_p128(vmull_high_p64((a), (b))))
// XOR two neon poly64x2_t registers
#define xor_p64(a, b) vreinterpretq_p64_u8(veorq_u8(vreinterpretq_u8_p64(a), vreinterpretq_u8_p64(b)))

// Shift a CRC by length bytes, as if that many zero bytes had been appended to the data.
// factors are the pre-computed constants for each 4 bit nibble of the length. Works for both 32 and 64 bit crcs.
static inline poly64x2_t shift_crc_pmull(poly64x2_t shifted_crc, uint64_t length, const uint64_t factors[16][16][2]) {
    int nibble_idx = 0;
    while (length > 0) {
        uint8_t nibble_len = length & 0xf;
        if (nibble_len) {
            // Get the pair of 4 bit nibble shift factors for the least significant 4 bits in the length
            poly64x2_t shift_factors = load_p64(factors[nibble_idx][nibble_len]);
            // Multiply both halves of the shifted value with the pair of pre-computed constants and fold them together
            shifted_crc = xor_p64(pmull_lo(shifted_crc, shift_factors), pmull_hi(shifted_crc, shift_factors));
        }
        // advance the nibble index and right shift the length for the next 4 bit nibble
        nibble_idx++;
        length >>= 4;
    }
    // Caller is responsible for modular reduction
    return shifted_crc;
}

#endif /* AWS_CHECKSUMS_PRIVATE_CRC_ARM_PMULL_H */
