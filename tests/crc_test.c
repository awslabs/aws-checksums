/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include "test_random.h"

#include <aws/checksums/checksums.h>
#include <aws/checksums/crc.h>
#include <aws/checksums/private/crc32_priv.h>
#include <aws/checksums/private/crc_util.h>

#include <aws/common/device_random.h>

#include <aws/testing/aws_test_harness.h>

static const uint8_t DATA_32_ZEROS[32] = {0};
static const uint8_t DATA_32_VALUES[32] = {0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
                                           16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};

static const uint8_t TEST_VECTOR[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

// The polynomial used for CRC32 (in bit-reflected form)
static const uint32_t POLY_CRC32 = 0xedb88320;
// Any input with the CRC32 of that input appended should produce this CRC32 value. (Note: inverting the bits)
static const uint32_t RESIDUE_CRC32 = ~0xdebb20e3;
static const uint32_t KNOWN_CRC32_32_ZEROES = 0x190A55AD;
static const uint32_t KNOWN_CRC32_32_VALUES = 0x91267E8A;
static const uint32_t KNOWN_CRC32_TEST_VECTOR = 0xCBF43926;

// The polynomial used for CRC32C (in bit-reflected form)
static const uint32_t POLY_CRC32C = 0x82f63b78;
// Any input with the CRC32c of that input appended should produce this CRC32c value. (Note: inverting the bits)
static const uint32_t RESIDUE_CRC32C = ~0xb798b438;
static const uint32_t KNOWN_CRC32C_32_ZEROES = 0x8A9136AA;
static const uint32_t KNOWN_CRC32C_32_VALUES = 0x46DD794E;
static const uint32_t KNOWN_CRC32C_TEST_VECTOR = 0xE3069283;

typedef uint32_t(crc_fn)(const uint8_t *input, int length, uint32_t previousCrc32);
#define CRC_FUNC_NAME(crc_func) #crc_func, crc_func
#define DATA_NAME(dataset) #dataset, dataset, sizeof(dataset)
#define TEST_BUFFER_SIZE 2048 + 64

// Slow reference implementation that computes a 32-bit bit-reflected/bit-inverted CRC using the provided polynomial.
static uint32_t s_crc_32_reference(const uint8_t *input, int length, const uint32_t previousCrc, uint32_t polynomial) {
    uint32_t crc = ~previousCrc;
    while (length-- > 0) {
        crc ^= *input++;
        for (int j = 8; j > 0; --j) {
            crc = (crc >> 1) ^ ((((crc & 1) ^ 1) - 1) & polynomial);
        }
    }
    return ~crc;
}

// Very, very slow reference implementation that computes a CRC32.
static uint32_t s_crc32_reference(const uint8_t *input, int length, const uint32_t previousCrc) {
    return s_crc_32_reference(input, length, previousCrc, POLY_CRC32);
}

// Very, very slow reference implementation that computes a CRC32c.
static uint32_t s_crc32c_reference(const uint8_t *input, int length, const uint32_t previousCrc) {
    return s_crc_32_reference(input, length, previousCrc, POLY_CRC32C);
}

/* Makes sure that the specified crc function produces the expected results for known input and output */
static int s_test_known_crc_32(
    const char *func_name,
    crc_fn *func,
    const char *data_name,
    const uint8_t *input,
    const size_t length,
    const uint32_t expected_crc,
    const uint32_t expected_residue) {

    uint32_t result = func(input, (int)length, 0);
    ASSERT_HEX_EQUALS(expected_crc, result, "%s(%s)", func_name, data_name);

    uint32_t result_le = aws_bswap32_if_be(result);
    // Compute the residue of the buffer (the CRC of the buffer plus its CRC) - will always be a constant value
    uint32_t residue = (uint32_t)func((const uint8_t *)&result_le, 4, result); // assuming little endian
    ASSERT_HEX_EQUALS(expected_residue, residue, "len %d residue %s(%s)", length, func_name, data_name);

    // chain the crc computation so 2 calls each operate on about 1/2 of the buffer
    uint32_t crc1 = func(input, (int)(length / 2), 0);
    result = func(input + (length / 2), (int)(length - length / 2), crc1);
    ASSERT_HEX_EQUALS(expected_crc, result, "chaining %s(%s)", func_name, data_name);

    crc1 = 0;
    for (size_t i = 0; i < length; ++i) {
        crc1 = func(input + i, 1, crc1);
    }
    ASSERT_HEX_EQUALS(expected_crc, crc1, "one byte at a time %s(%s)", func_name, data_name);

    return AWS_OP_SUCCESS;
}

/* helper function that tests increasing input data lengths vs the reference crc function */
static int s_test_vs_reference_crc_32(
    struct aws_allocator *allocator,
    uint32_t polynomial,
    uint32_t residue,
    const char *func_name,
    crc_fn *func) {

    int res = 0;

    struct aws_byte_buf test_buf;
    ASSERT_SUCCESS(aws_byte_buf_init(&test_buf, allocator, TEST_BUFFER_SIZE));

    // Spin through buffer offsets
    for (int off = 0; off < 16; off++) {
        // Fill the test buffer with different values for each iteration
        aws_byte_buf_write_u8_n(&test_buf, (uint8_t)off + 129, test_buf.capacity - test_buf.len);
        uint32_t expected = 0;
        int len = 1;
        // Spin through input data lengths
        for (int i = 0; i < (TEST_BUFFER_SIZE - off) && !res; i++, len++) {
            test_buf.buffer[off + i] = (uint8_t)((i + 1) * 131);
            // Compute the expected CRC one byte at a time using the reference function
            expected = s_crc_32_reference(&test_buf.buffer[off + i], 1, expected, polynomial);
            // Recompute the full CRC of the buffer at each offset and length and compare against expected value
            res |= s_test_known_crc_32(func_name, func, "test_buffer", &test_buf.buffer[off], len, expected, residue);
            if (res != 0) {
                continue;
            }
        }
        aws_byte_buf_reset(&test_buf, false);
    }
    aws_byte_buf_clean_up(&test_buf);

    return res;
}

/* helper function that groups crc32 tests*/
static int s_test_known_crc32(struct aws_allocator *allocator, const char *func_name, crc_fn *func) {
    int res = 0;
    res |= s_test_known_crc_32(func_name, func, DATA_NAME(DATA_32_ZEROS), KNOWN_CRC32_32_ZEROES, RESIDUE_CRC32);
    res |= s_test_known_crc_32(func_name, func, DATA_NAME(DATA_32_VALUES), KNOWN_CRC32_32_VALUES, RESIDUE_CRC32);
    res |= s_test_known_crc_32(func_name, func, DATA_NAME(TEST_VECTOR), KNOWN_CRC32_TEST_VECTOR, RESIDUE_CRC32);
    if (func != s_crc32_reference) {
        res |= s_test_vs_reference_crc_32(allocator, POLY_CRC32, RESIDUE_CRC32, func_name, func);
    }
    return res;
}

/* helper function that groups crc32c tests*/
static int s_test_known_crc32c(struct aws_allocator *allocator, const char *func_name, crc_fn *func) {
    int res = 0;

    res |= s_test_known_crc_32(func_name, func, DATA_NAME(DATA_32_ZEROS), KNOWN_CRC32C_32_ZEROES, RESIDUE_CRC32C);
    res |= s_test_known_crc_32(func_name, func, DATA_NAME(DATA_32_VALUES), KNOWN_CRC32C_32_VALUES, RESIDUE_CRC32C);
    res |= s_test_known_crc_32(func_name, func, DATA_NAME(TEST_VECTOR), KNOWN_CRC32C_TEST_VECTOR, RESIDUE_CRC32C);
    if (func != s_crc32c_reference) {
        res |= s_test_vs_reference_crc_32(allocator, POLY_CRC32C, RESIDUE_CRC32C, func_name, func);
    }

    return res;
}

/**
 * Quick sanity check of some known CRC values for known input.
 * The reference functions are included in these tests to verify that they aren't obviously broken.
 */
static int s_test_crc32c(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    int res = 0;

    res |= s_test_known_crc32c(allocator, CRC_FUNC_NAME(s_crc32c_reference));
    res |= s_test_known_crc32c(allocator, CRC_FUNC_NAME(aws_checksums_crc32c_sw));
    res |= s_test_known_crc32c(allocator, CRC_FUNC_NAME(aws_checksums_crc32c));

    return res;
}
AWS_TEST_CASE(test_crc32c, s_test_crc32c)

static int s_test_crc32c_init(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_checksums_library_init(allocator);

    int res = 0;

    res |= s_test_known_crc32c(allocator, CRC_FUNC_NAME(s_crc32c_reference));
    res |= s_test_known_crc32c(allocator, CRC_FUNC_NAME(aws_checksums_crc32c_sw));
    res |= s_test_known_crc32c(allocator, CRC_FUNC_NAME(aws_checksums_crc32c));

    aws_checksums_library_clean_up();

    return res;
}
AWS_TEST_CASE(test_crc32c_init, s_test_crc32c_init)

static int s_test_crc32(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    int res = 0;

    res |= s_test_known_crc32(allocator, CRC_FUNC_NAME(s_crc32_reference));
    res |= s_test_known_crc32(allocator, CRC_FUNC_NAME(aws_checksums_crc32_sw));
    res |= s_test_known_crc32(allocator, CRC_FUNC_NAME(aws_checksums_crc32));

    return res;
}
AWS_TEST_CASE(test_crc32, s_test_crc32)

static int s_test_crc32_init(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_checksums_library_init(allocator);

    int res = 0;

    res |= s_test_known_crc32(allocator, CRC_FUNC_NAME(s_crc32_reference));
    res |= s_test_known_crc32(allocator, CRC_FUNC_NAME(aws_checksums_crc32_sw));
    res |= s_test_known_crc32(allocator, CRC_FUNC_NAME(aws_checksums_crc32));

    aws_checksums_library_clean_up();

    return res;
}
AWS_TEST_CASE(test_crc32_init, s_test_crc32_init)

static int s_test_large_buffer_crc32(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;
#if SIZE_BITS == 32 || defined(__OpenBSD__) /* openbsd fails to allocate big buffer */
    (void)allocator;
    return AWS_OP_SKIP;
#else
    const size_t len = 3 * 1024 * 1024 * 1024ULL;
    const uint8_t *many_zeroes = aws_mem_calloc(allocator, len, sizeof(uint8_t));
    uint32_t result = aws_checksums_crc32_ex(many_zeroes, len, 0);
    aws_mem_release(allocator, (void *)many_zeroes);
    ASSERT_HEX_EQUALS(0x480BBE37, result);
    return AWS_OP_SUCCESS;
#endif
}
AWS_TEST_CASE(test_large_buffer_crc32, s_test_large_buffer_crc32)

static int s_test_crc32_combine(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_checksums_library_init(allocator);

    uint8_t *a = (uint8_t *)"aaaa";
    uint8_t *b = (uint8_t *)"bbbb";
    uint8_t *ab = (uint8_t *)"aaaabbbb";

    uint32_t crc_a = aws_checksums_crc32(a, 4, 0);
    uint32_t crc_b = aws_checksums_crc32(b, 4, 0);
    uint32_t crc_ab = aws_checksums_crc32(ab, 8, 0);

    ASSERT_INT_EQUALS(crc_ab, aws_checksums_crc32_combine(crc_a, crc_b, 4));

    uint8_t *c = (uint8_t *)"cccccccccccccccccccc";
    uint8_t *d = (uint8_t *)"dd";
    uint8_t *cd = (uint8_t *)"ccccccccccccccccccccdd";

    uint32_t crc_c = aws_checksums_crc32(c, 20, 0);
    uint32_t crc_d = aws_checksums_crc32(d, 2, 0);
    uint32_t crc_cd = aws_checksums_crc32(cd, 22, 0);

    ASSERT_INT_EQUALS(crc_cd, aws_checksums_crc32_combine(crc_c, crc_d, 2));

    uint8_t *e = (uint8_t *)"";
    uint8_t *f = (uint8_t *)"ffff";
    uint8_t *ef = (uint8_t *)"ffff";

    uint32_t crc_e = aws_checksums_crc32(e, 0, 0);
    uint32_t crc_f = aws_checksums_crc32(f, 4, 0);
    uint32_t crc_ef = aws_checksums_crc32(ef, 4, 0);

    ASSERT_INT_EQUALS(crc_ef, aws_checksums_crc32_combine(crc_e, crc_f, 4));

    aws_checksums_library_clean_up();

    return AWS_OP_SUCCESS;
}
AWS_TEST_CASE(test_crc32_combine, s_test_crc32_combine)

static int s_test_crc32_combine_large(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;
    /* split a real buffer at various points, so that len2 has many different non-zero nibbles */
    const size_t total = 1024 * 1024 + 4321;
    uint8_t *data = aws_mem_acquire(allocator, total);
    for (size_t i = 0; i < total; ++i) {
        data[i] = (uint8_t)((i * 31) ^ (i >> 8));
    }
    const uint32_t expected = aws_checksums_crc32(data, (int)total, 0);
    const size_t splits[] = {0, 1, 15, 16, 17, 255, 4096, 65535, 65536, 0xABCDE, total - 1, total};
    for (size_t i = 0; i < AWS_ARRAY_SIZE(splits); ++i) {
        const size_t len2 = total - splits[i];
        const uint32_t crc1 = aws_checksums_crc32(data, (int)splits[i], 0);
        const uint32_t crc2 = aws_checksums_crc32(data + splits[i], (int)len2, 0);
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32_combine(crc1, crc2, len2));
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32_combine_sw(crc1, crc2, len2));
    }
    aws_mem_release(allocator, data);

    /* len2 too large to checksum for real: shifting by a then b must equal shifting by a + b */
    const uint64_t lengths[] = {UINT32_MAX, 1ULL << 32, (5ULL << 40) + 12345, 0x7EDCBA9876543210ULL};
    for (size_t i = 0; i < AWS_ARRAY_SIZE(lengths); ++i) {
        const uint64_t a = lengths[i];
        const uint64_t b = 0x123456789ULL;
        const uint32_t in_two_steps =
            aws_checksums_crc32_combine_sw(aws_checksums_crc32_combine_sw(expected, 0, a), 0, b);
        ASSERT_HEX_EQUALS(in_two_steps, aws_checksums_crc32_combine_sw(expected, 0, a + b));
        ASSERT_HEX_EQUALS(in_two_steps, aws_checksums_crc32_combine(expected, 0, a + b));
    }
    return AWS_OP_SUCCESS;
}
AWS_TEST_CASE(test_crc32_combine_large, s_test_crc32_combine_large)

/*
 * Checks crc32 combine against randomly generated inputs. The seed is fixed, so every run and platform tests the same
 * inputs and any failure is reproducible.
 *
 * combine(crc1, crc2, len2) takes the checksums of two adjacent pieces of data, A and B, where len2 is the length of B,
 * and returns the checksum of A followed by B without needing the data itself.
 *
 * Part 1 compares combine against checksums of real data, which proves it correct but only for small len2.
 * Part 2 uses made up checksums, which allows for any len2 up to 2^64 - 1, and checks that:
 *  - the public function, which may use a hardware specific implementation, matches the C implementation.
 *  - combining in two steps matches combining in one.
 */
static int s_test_crc32_combine_random(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;
    uint64_t rng = TEST_RANDOM_SEED;

    /*
     * Part 1: pick a random slice of a random buffer, split it in two at a random point, and checksum each piece
     * separately. Combining those must give the same result as checksumming the whole slice in one go.
     * Either piece can be empty.
     */
    enum { MAX_LEN = 4096 };
    uint8_t *data = aws_mem_acquire(allocator, MAX_LEN);
    for (size_t i = 0; i < MAX_LEN; ++i) {
        data[i] = (uint8_t)test_random_u64(&rng);
    }
    for (size_t i = 0; i < 5000; ++i) {
        const size_t total = (size_t)(test_random_u64(&rng) % (MAX_LEN + 1));
        const size_t offset = (size_t)(test_random_u64(&rng) % (MAX_LEN - total + 1));
        const size_t len1 = (size_t)(test_random_u64(&rng) % (total + 1));
        const size_t len2 = total - len1;
        const uint8_t *input = data + offset;
        const uint32_t expected = aws_checksums_crc32(input, (int)total, 0);
        const uint32_t crc1 = aws_checksums_crc32(input, (int)len1, 0);
        const uint32_t crc2 = aws_checksums_crc32(input + len1, (int)len2, 0);
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32_combine(crc1, crc2, len2));
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32_combine_sw(crc1, crc2, len2));
    }
    aws_mem_release(allocator, data);

    /*
     * Part 2: combine only does math on the checksums, so they don't have to come from real data. len2 has a random
     * number of significant bits, because a plain random 64 bit value would almost never be small.
     */
    for (size_t i = 0; i < 20000; ++i) {
        const uint32_t crc1 = (uint32_t)test_random_u64(&rng);
        const uint32_t crc2 = (uint32_t)test_random_u64(&rng);
        const uint64_t len2 = test_random_length(&rng);

        /* The public function must match the C implementation. This only compares different code where the library has
         * a hardware specific combine for this cpu, otherwise both run the C implementation. */
        const uint32_t expected = aws_checksums_crc32_combine_sw(crc1, crc2, len2);
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32_combine(crc1, crc2, len2));

        /*
         * The implementations share lookup tables, so a wrong table entry could make them agree on a wrong result.
         * Catch that by splitting len2 into a + b, which uses different table entries: appending a zero-checksum piece
         * of length a, and then crc2 with length b, must equal appending crc2 with length len2.
         */
        if (len2 > 0) {
            const uint64_t a = test_random_u64(&rng) % len2;
            const uint64_t b = len2 - a;
            ASSERT_HEX_EQUALS(
                expected, aws_checksums_crc32_combine_sw(aws_checksums_crc32_combine_sw(crc1, 0, a), crc2, b));
        }
    }
    return AWS_OP_SUCCESS;
}
AWS_TEST_CASE(test_crc32_combine_random, s_test_crc32_combine_random)

static int s_test_crc32c_combine(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_checksums_library_init(allocator);

    uint8_t *a = (uint8_t *)"aaaa";
    uint8_t *b = (uint8_t *)"bbbb";
    uint8_t *ab = (uint8_t *)"aaaabbbb";

    uint32_t crc_a = aws_checksums_crc32c(a, 4, 0);
    uint32_t crc_b = aws_checksums_crc32c(b, 4, 0);
    uint32_t crc_ab = aws_checksums_crc32c(ab, 8, 0);

    ASSERT_INT_EQUALS(crc_ab, aws_checksums_crc32c_combine(crc_a, crc_b, 4));

    uint8_t *c = (uint8_t *)"cccccccccccccccccccc";
    uint8_t *d = (uint8_t *)"dd";
    uint8_t *cd = (uint8_t *)"ccccccccccccccccccccdd";

    uint32_t crc_c = aws_checksums_crc32c(c, 20, 0);
    uint32_t crc_d = aws_checksums_crc32c(d, 2, 0);
    uint32_t crc_cd = aws_checksums_crc32c(cd, 22, 0);

    ASSERT_INT_EQUALS(crc_cd, aws_checksums_crc32c_combine(crc_c, crc_d, 2));

    uint8_t *e = (uint8_t *)"";
    uint8_t *f = (uint8_t *)"ffff";
    uint8_t *ef = (uint8_t *)"ffff";

    uint32_t crc_e = aws_checksums_crc32c(e, 0, 0);
    uint32_t crc_f = aws_checksums_crc32c(f, 4, 0);
    uint32_t crc_ef = aws_checksums_crc32c(ef, 4, 0);

    ASSERT_INT_EQUALS(crc_ef, aws_checksums_crc32c_combine(crc_e, crc_f, 4));

    aws_checksums_library_clean_up();

    return AWS_OP_SUCCESS;
}
AWS_TEST_CASE(test_crc32c_combine, s_test_crc32c_combine)

static int s_test_crc32c_combine_large(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;
    /* split a real buffer at various points, so that len2 has many different non-zero nibbles */
    const size_t total = 1024 * 1024 + 4321;
    uint8_t *data = aws_mem_acquire(allocator, total);
    for (size_t i = 0; i < total; ++i) {
        data[i] = (uint8_t)((i * 31) ^ (i >> 8));
    }
    const uint32_t expected = aws_checksums_crc32c(data, (int)total, 0);
    const size_t splits[] = {0, 1, 15, 16, 17, 255, 4096, 65535, 65536, 0xABCDE, total - 1, total};
    for (size_t i = 0; i < AWS_ARRAY_SIZE(splits); ++i) {
        const size_t len2 = total - splits[i];
        const uint32_t crc1 = aws_checksums_crc32c(data, (int)splits[i], 0);
        const uint32_t crc2 = aws_checksums_crc32c(data + splits[i], (int)len2, 0);
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32c_combine(crc1, crc2, len2));
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32c_combine_sw(crc1, crc2, len2));
    }
    aws_mem_release(allocator, data);

    /* len2 too large to checksum for real: shifting by a then b must equal shifting by a + b */
    const uint64_t lengths[] = {UINT32_MAX, 1ULL << 32, (5ULL << 40) + 12345, 0x7EDCBA9876543210ULL};
    for (size_t i = 0; i < AWS_ARRAY_SIZE(lengths); ++i) {
        const uint64_t a = lengths[i];
        const uint64_t b = 0x123456789ULL;
        const uint32_t in_two_steps =
            aws_checksums_crc32c_combine_sw(aws_checksums_crc32c_combine_sw(expected, 0, a), 0, b);
        ASSERT_HEX_EQUALS(in_two_steps, aws_checksums_crc32c_combine_sw(expected, 0, a + b));
        ASSERT_HEX_EQUALS(in_two_steps, aws_checksums_crc32c_combine(expected, 0, a + b));
    }
    return AWS_OP_SUCCESS;
}
AWS_TEST_CASE(test_crc32c_combine_large, s_test_crc32c_combine_large)

/*
 * Checks crc32c combine against randomly generated inputs. The seed is fixed, so every run and platform tests the same
 * inputs and any failure is reproducible.
 *
 * combine(crc1, crc2, len2) takes the checksums of two adjacent pieces of data, A and B, where len2 is the length of B,
 * and returns the checksum of A followed by B without needing the data itself.
 *
 * Part 1 compares combine against checksums of real data, which proves it correct but only for small len2.
 * Part 2 uses made up checksums, which allows for any len2 up to 2^64 - 1, and checks that:
 *  - the public function, which may use a hardware specific implementation, matches the C implementation.
 *  - combining in two steps matches combining in one.
 */
static int s_test_crc32c_combine_random(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;
    uint64_t rng = TEST_RANDOM_SEED;

    /*
     * Part 1: pick a random slice of a random buffer, split it in two at a random point, and checksum each piece
     * separately. Combining those must give the same result as checksumming the whole slice in one go.
     * Either piece can be empty.
     */
    enum { MAX_LEN = 4096 };
    uint8_t *data = aws_mem_acquire(allocator, MAX_LEN);
    for (size_t i = 0; i < MAX_LEN; ++i) {
        data[i] = (uint8_t)test_random_u64(&rng);
    }
    for (size_t i = 0; i < 5000; ++i) {
        const size_t total = (size_t)(test_random_u64(&rng) % (MAX_LEN + 1));
        const size_t offset = (size_t)(test_random_u64(&rng) % (MAX_LEN - total + 1));
        const size_t len1 = (size_t)(test_random_u64(&rng) % (total + 1));
        const size_t len2 = total - len1;
        const uint8_t *input = data + offset;
        const uint32_t expected = aws_checksums_crc32c(input, (int)total, 0);
        const uint32_t crc1 = aws_checksums_crc32c(input, (int)len1, 0);
        const uint32_t crc2 = aws_checksums_crc32c(input + len1, (int)len2, 0);
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32c_combine(crc1, crc2, len2));
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32c_combine_sw(crc1, crc2, len2));
    }
    aws_mem_release(allocator, data);

    /*
     * Part 2: combine only does math on the checksums, so they don't have to come from real data. len2 has a random
     * number of significant bits, because a plain random 64 bit value would almost never be small.
     */
    for (size_t i = 0; i < 20000; ++i) {
        const uint32_t crc1 = (uint32_t)test_random_u64(&rng);
        const uint32_t crc2 = (uint32_t)test_random_u64(&rng);
        const uint64_t len2 = test_random_length(&rng);

        /* The public function must match the C implementation. This only compares different code where the library has
         * a hardware specific combine for this cpu, otherwise both run the C implementation. */
        const uint32_t expected = aws_checksums_crc32c_combine_sw(crc1, crc2, len2);
        ASSERT_HEX_EQUALS(expected, aws_checksums_crc32c_combine(crc1, crc2, len2));

        /*
         * The implementations share lookup tables, so a wrong table entry could make them agree on a wrong result.
         * Catch that by splitting len2 into a + b, which uses different table entries: appending a zero-checksum piece
         * of length a, and then crc2 with length b, must equal appending crc2 with length len2.
         */
        if (len2 > 0) {
            const uint64_t a = test_random_u64(&rng) % len2;
            const uint64_t b = len2 - a;
            ASSERT_HEX_EQUALS(
                expected, aws_checksums_crc32c_combine_sw(aws_checksums_crc32c_combine_sw(crc1, 0, a), crc2, b));
        }
    }
    return AWS_OP_SUCCESS;
}
AWS_TEST_CASE(test_crc32c_combine_random, s_test_crc32c_combine_random)
