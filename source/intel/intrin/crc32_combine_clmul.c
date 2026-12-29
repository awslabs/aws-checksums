/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <aws/checksums/private/crc32_priv.h>

// msvc compilers older than 2019 are missing some intrinsics. Gate those off.
#if defined(AWS_ARCH_INTEL_X64) && defined(AWS_HAVE_CLMUL) && !(defined(_MSC_VER) && _MSC_VER < 1920)

#    include <aws/checksums/private/crc_intel_clmul.h>

static inline uint32_t s_combine_crc32_clmul(
    const aws_checksums_crc32_constants_t *constants,
    uint32_t crc1,
    uint32_t crc2,
    uint64_t len2) {
    if (AWS_UNLIKELY(len2 == 0)) {
        return crc1;
    }

    // Load the bit-reflected CRC into the upper half of the register
    __m128i shifted_crc = _mm_bslli_si128(_mm_cvtsi32_si128((int32_t)crc1), 8);

    // Shift the CRC by the given length
    shifted_crc = shift_crc_clmul(shifted_crc, len2, constants->shift_factors);

    // Barrett modular reduction, simplified because the shift factors are 32 bits, so products never exceed 96 bits.
    // mu is only 32 bits, but that is enough to clear the whole lower half: the shift factors used for the upper half
    // have their low 32 bits clear, which means the low 32 bits of shifted_crc are always zero.
    const __m128i mu_poly = load_xmm(constants->mu_poly);
    // Multiply the lower half of the shifted crc by mu
    __m128i mul_by_mu = _mm_clmulepi64_si128(mu_poly, shifted_crc, 0x00);
    // Multiply the lower half of the mul_by_mu result by poly (it's in the upper half)
    __m128i mul_by_poly = _mm_clmulepi64_si128(mu_poly, mul_by_mu, 0x01);
    __m128i reduced = _mm_xor_si128(shifted_crc, mul_by_poly);

    // Reduction result is in the upper half
    return (uint32_t)_mm_extract_epi32(reduced, 2) ^ crc2;
}

/** Combine CRC32 (Ethernet, gzip, et. al.) checksums using clmul instructions. */
uint32_t aws_checksums_crc32_combine_clmul(uint32_t crc1, uint32_t crc2, uint64_t len2) {
    return s_combine_crc32_clmul(&aws_checksums_crc32_constants, crc1, crc2, len2);
}

/** Combine CRC32C (iSCSI) checksums using clmul instructions. */
uint32_t aws_checksums_crc32c_combine_clmul(uint32_t crc1, uint32_t crc2, uint64_t len2) {
    return s_combine_crc32_clmul(&aws_checksums_crc32c_constants, crc1, crc2, len2);
}

#endif /* defined(AWS_ARCH_INTEL_X64) && defined(AWS_HAVE_CLMUL) && !(defined(_MSC_VER) && _MSC_VER < 1920) */
