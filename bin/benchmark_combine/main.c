/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

/*
 * Benchmarks every crc combine variant over a range of len2 values, and checks that all variants agree.
 *
 * Variants:
 *  - bitwise:    simple O(len2) reference loop, local to this benchmark.
 *  - sw:         the library's C implementation.
 *  - dispatched: the public API, i.e. whatever the library picks for this cpu.
 */

#include <aws/checksums/crc.h>
#include <aws/checksums/private/crc32_priv.h>
#include <aws/checksums/private/crc64_priv.h>

#include <aws/common/clock.h>
#include <aws/common/cpuid.h>

#include <inttypes.h>
#include <stdio.h>

/* Keep doubling the iteration count until a measurement takes at least this long. */
#define MIN_SAMPLE_NS 20000000ULL
/* Report the fastest of this many samples. */
#define NUM_SAMPLES 3
/* Skip a measurement if a variant that is already slow is predicted to take longer than this per call. */
#define MAX_CALL_NS 1000000000.0
/* Variants faster than this per call are never skipped. */
#define SLOW_CALL_NS 1000000.0

typedef uint64_t(combine_fn)(uint64_t crc1, uint64_t crc2, uint64_t len2);

static uint64_t s_bitwise(uint64_t poly, uint64_t crc1, uint64_t crc2, uint64_t len2) {
    for (uint64_t i = 0; i < len2; ++i) {
        for (int bit = 0; bit < 8; ++bit) {
            crc1 = (crc1 >> 1) ^ ((crc1 & 1) ? poly : 0);
        }
    }
    return crc1 ^ crc2;
}

static uint64_t s_crc32_bitwise(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return s_bitwise(0xEDB88320ULL, crc1, crc2, len2);
}

static uint64_t s_crc32_sw(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return aws_checksums_crc32_combine_sw((uint32_t)crc1, (uint32_t)crc2, len2);
}

static uint64_t s_crc32_dispatched(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return aws_checksums_crc32_combine((uint32_t)crc1, (uint32_t)crc2, len2);
}

static uint64_t s_crc32c_bitwise(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return s_bitwise(0x82F63B78ULL, crc1, crc2, len2);
}

static uint64_t s_crc32c_sw(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return aws_checksums_crc32c_combine_sw((uint32_t)crc1, (uint32_t)crc2, len2);
}

static uint64_t s_crc32c_dispatched(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return aws_checksums_crc32c_combine((uint32_t)crc1, (uint32_t)crc2, len2);
}

static uint64_t s_crc64nvme_bitwise(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return s_bitwise(0x9A6C9329AC4BC9B5ULL, crc1, crc2, len2);
}

/* These look redundant, but the address of a dllimport function can't be used in a static initializer (MSVC C4232). */
static uint64_t s_crc64nvme_sw(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return aws_checksums_crc64nvme_combine_sw(crc1, crc2, len2);
}

static uint64_t s_crc64nvme_dispatched(uint64_t crc1, uint64_t crc2, uint64_t len2) {
    return aws_checksums_crc64nvme_combine(crc1, crc2, len2);
}

struct combine_variant {
    const char *name;
    combine_fn *fn;
};

#define NUM_VARIANTS 3

struct combine_algorithm {
    const char *name;
    uint64_t crc_mask;
    struct combine_variant variants[NUM_VARIANTS];
};

static const struct combine_algorithm s_algorithms[] = {
    {
        .name = "crc32",
        .crc_mask = UINT32_MAX,
        .variants = {{"bitwise", s_crc32_bitwise}, {"sw", s_crc32_sw}, {"dispatched", s_crc32_dispatched}},
    },
    {
        .name = "crc32c",
        .crc_mask = UINT32_MAX,
        .variants = {{"bitwise", s_crc32c_bitwise}, {"sw", s_crc32c_sw}, {"dispatched", s_crc32c_dispatched}},
    },
    {
        .name = "crc64nvme",
        .crc_mask = UINT64_MAX,
        .variants = {{"bitwise", s_crc64nvme_bitwise}, {"sw", s_crc64nvme_sw}, {"dispatched", s_crc64nvme_dispatched}},
    },
};

/*
 * Must be ascending. Table based variants do one multiply per non-zero nibble of len2, so each power of 2 (one
 * multiply, best case) is paired with the value just below it (every nibble set, worst case).
 */
static const uint64_t s_lengths[] = {
    1,
    16,
    (1ULL << 10) - 1,
    1ULL << 10,
    (1ULL << 16) - 1,
    1ULL << 16,
    (1ULL << 20) - 1,
    1ULL << 20,
    (8ULL << 20) - 1, /* typical S3 part size */
    8ULL << 20,
    (1ULL << 30) - 1,
    1ULL << 30,
    (1ULL << 40) - 1,
    1ULL << 40,
    UINT64_MAX,
};

/* Prevents the compiler from discarding the benchmarked calls. */
static volatile uint64_t s_sink;

static uint64_t s_time_calls(combine_fn *fn, uint64_t crc1, uint64_t crc2, uint64_t len2, uint64_t iterations) {
    uint64_t start = 0;
    uint64_t end = 0;
    aws_high_res_clock_get_ticks(&start);
    /* Feed each result into the next call, so this measures latency and calls cannot overlap. */
    for (uint64_t i = 0; i < iterations; ++i) {
        crc1 = fn(crc1, crc2, len2);
    }
    aws_high_res_clock_get_ticks(&end);
    s_sink = crc1;
    return end - start;
}

static double s_measure_ns_per_call(combine_fn *fn, uint64_t crc1, uint64_t crc2, uint64_t len2) {
    uint64_t iterations = 1;
    uint64_t best = s_time_calls(fn, crc1, crc2, len2, iterations);
    while (best < MIN_SAMPLE_NS) {
        iterations *= 2;
        best = s_time_calls(fn, crc1, crc2, len2, iterations);
    }

    for (int i = 1; i < NUM_SAMPLES; ++i) {
        uint64_t elapsed = s_time_calls(fn, crc1, crc2, len2, iterations);
        if (elapsed < best) {
            best = elapsed;
        }
    }
    return (double)best / (double)iterations;
}

/* Returns the number of mismatches between variants. */
static int s_profile_algorithm(const struct combine_algorithm *algorithm) {
    const uint64_t crc1 = 0x0123456789ABCDEFULL & algorithm->crc_mask;
    const uint64_t crc2 = 0xFEDCBA9876543210ULL & algorithm->crc_mask;
    double previous_ns[NUM_VARIANTS] = {0};
    uint64_t previous_len = 1;
    int mismatches = 0;

    fprintf(stdout, "--------%s combine, ns per call---------\n%20s", algorithm->name, "len2");
    for (size_t v = 0; v < NUM_VARIANTS; ++v) {
        fprintf(stdout, " %14s", algorithm->variants[v].name);
    }
    fprintf(stdout, "\n");

    for (size_t l = 0; l < AWS_ARRAY_SIZE(s_lengths); ++l) {
        const uint64_t len2 = s_lengths[l];
        const double growth = (double)len2 / (double)previous_len;
        bool have_expected = false;
        uint64_t expected = 0;

        fprintf(stdout, "%20" PRIu64, len2);
        for (size_t v = 0; v < NUM_VARIANTS; ++v) {
            combine_fn *fn = algorithm->variants[v].fn;

            /* Once skipped, previous_ns holds the prediction, so all longer lengths are skipped too. */
            if (previous_ns[v] > SLOW_CALL_NS && previous_ns[v] * growth > MAX_CALL_NS) {
                previous_ns[v] *= growth;
                fprintf(stdout, " %14s", "skipped");
                continue;
            }

            /* Also resolves the dispatched function pointers before timing starts. */
            const uint64_t result = fn(crc1, crc2, len2);
            if (!have_expected) {
                expected = result;
                have_expected = true;
            }

            previous_ns[v] = s_measure_ns_per_call(fn, crc1, crc2, len2);
            fprintf(stdout, " %14.1f", previous_ns[v]);
            if (result != expected) {
                fprintf(stdout, " (MISMATCH)");
                ++mismatches;
            }
            fflush(stdout);
        }
        fprintf(stdout, "\n");
        previous_len = len2;
    }
    fprintf(stdout, "\n");
    return mismatches;
}

int main(void) {
    fprintf(stdout, "clmul: %s\n", aws_cpu_has_feature(AWS_CPU_FEATURE_CLMUL) ? "true" : "false");
    fprintf(stdout, "arm pmull: %s\n\n", aws_cpu_has_feature(AWS_CPU_FEATURE_ARM_PMULL) ? "true" : "false");

    int mismatches = 0;
    for (size_t i = 0; i < AWS_ARRAY_SIZE(s_algorithms); ++i) {
        mismatches += s_profile_algorithm(&s_algorithms[i]);
    }

    if (mismatches) {
        fprintf(stderr, "ERROR: %d results did not match between variants\n", mismatches);
        return 1;
    }
    return 0;
}
