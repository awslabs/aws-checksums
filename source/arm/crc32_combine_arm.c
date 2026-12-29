/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <aws/checksums/private/crc32_priv.h>
#include <aws/common/config.h>

#if INTPTR_MAX == INT64_MAX && defined(AWS_HAVE_ARMv8_1)

#    include <aws/checksums/private/crc_arm_pmull.h>

static inline uint32_t s_combine_crc32_pmull(
    const aws_checksums_crc32_constants_t *constants,
    uint32_t crc1,
    uint32_t crc2,
    uint64_t len2) {
    if (AWS_UNLIKELY(len2 == 0)) {
        return crc1;
    }

    // Load the bit-reflected CRC into the upper half of the register
    poly64x2_t shifted_crc = vcombine_p64(vcreate_p64(0), vcreate_p64(crc1));

    // Shift the CRC by the given length
    shifted_crc = shift_crc_pmull(shifted_crc, len2, constants->shift_factors);

    // Barrett modular reduction, simplified because the shift factors are 32 bits, so products never exceed 96 bits.
    // mu is only 32 bits, but that is enough to clear the whole lower half: the shift factors used for the upper half
    // have their low 32 bits clear, which means the low 32 bits of shifted_crc are always zero.
    const poly64x2_t mu_poly = load_p64(constants->mu_poly);
    const poly64x2_t poly = vextq_p64(mu_poly, mu_poly, 1);
    // Multiply the lower half of shifted_crc by mu, multiply that result by poly, and add it to shifted_crc
    const poly64x2_t reduced = xor_p64(shifted_crc, pmull_lo(poly, pmull_lo(mu_poly, shifted_crc)));

    // Reduction result is in the upper half
    return (uint32_t)vgetq_lane_u64(vreinterpretq_u64_p64(reduced), 1) ^ crc2;
}

/** Combine CRC32 (Ethernet, gzip, et. al.) checksums using ARMv8 pmull instructions. */
uint32_t aws_checksums_crc32_combine_arm_pmull(uint32_t crc1, uint32_t crc2, uint64_t len2) {
    return s_combine_crc32_pmull(&aws_checksums_crc32_constants, crc1, crc2, len2);
}

/** Combine CRC32C (iSCSI) checksums using ARMv8 pmull instructions. */
uint32_t aws_checksums_crc32c_combine_arm_pmull(uint32_t crc1, uint32_t crc2, uint64_t len2) {
    return s_combine_crc32_pmull(&aws_checksums_crc32c_constants, crc1, crc2, len2);
}

#endif // INTPTR_MAX == INT64_MAX && defined(AWS_HAVE_ARMv8_1)
