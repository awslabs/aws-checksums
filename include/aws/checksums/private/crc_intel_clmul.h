#ifndef AWS_CHECKSUMS_PRIVATE_CRC_INTEL_CLMUL_H
#define AWS_CHECKSUMS_PRIVATE_CRC_INTEL_CLMUL_H
/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

/* Helpers shared by the x64 clmul implementations. Only include from files compiled with AWS_CLMUL_FLAG. */

#include <emmintrin.h>
#include <smmintrin.h>
#include <stdint.h>
#include <wmmintrin.h>

#define load_xmm(ptr) _mm_loadu_si128((const __m128i *)(const void *)(ptr))
#define cmull_xmm_hi(xmm1, xmm2) _mm_clmulepi64_si128((xmm1), (xmm2), 0x11)
#define cmull_xmm_lo(xmm1, xmm2) _mm_clmulepi64_si128((xmm1), (xmm2), 0x00)
#define cmull_xmm_pair(xmm1, xmm2) _mm_xor_si128(cmull_xmm_hi((xmm1), (xmm2)), cmull_xmm_lo((xmm1), (xmm2)))

// Shift a CRC by length bytes, as if that many zero bytes had been appended to the data.
// factors are the pre-computed constants for each 4 bit nibble of the length. Works for both 32 and 64 bit crcs.
static inline __m128i shift_crc_clmul(__m128i shifted_crc, uint64_t length, const uint64_t factors[16][16][2]) {
    int nibble_idx = 0;
    while (length > 0) {
        uint8_t nibble = length & 0xf;
        if (nibble) {
            // Multiply both halves of the shifted value with the pair of pre-computed constants and fold them together
            shifted_crc = cmull_xmm_pair(shifted_crc, load_xmm(factors[nibble_idx][nibble]));
        }
        // advance the nibble index and right shift the length for the next 4 bit nibble
        nibble_idx++;
        length >>= 4;
    }
    // Caller is responsible for modular reduction
    return shifted_crc;
}

#endif /* AWS_CHECKSUMS_PRIVATE_CRC_INTEL_CLMUL_H */
