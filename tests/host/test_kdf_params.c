#include "kdbx_kdf_params.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static size_t put_u16(uint8_t* p, uint16_t v) {
    p[0] = v & 0xFF;
    p[1] = v >> 8;
    return 2;
}

static size_t put_u32(uint8_t* p, uint32_t v) {
    p[0] = v;
    p[1] = v >> 8;
    p[2] = v >> 16;
    p[3] = v >> 24;
    return 4;
}

static size_t put_u64(uint8_t* p, uint64_t v) {
    put_u32(p, (uint32_t)v);
    put_u32(p + 4, (uint32_t)(v >> 32));
    return 8;
}

static size_t put_entry(uint8_t* p, uint8_t type, const char* name,
                        const uint8_t* value, uint32_t value_size) {
    p[0] = type;
    size_t n = 1 + put_u32(p + 1, (uint32_t)strlen(name));
    memcpy(p + n, name, strlen(name));
    n += strlen(name);
    n += put_u32(p + n, value_size);
    memcpy(p + n, value, value_size);
    n += value_size;
    return n;
}

static const uint8_t UUID_ARGON2D[16] = {
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B,
    0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C};
static const uint8_t UUID_ARGON2ID[16] = {
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73,
    0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6};

/* Builds an Argon2 KDF dictionary; `memory`, `iterations`, `parallelism` and
 * `version` are overridable to exercise validation. Pass `salt_size == 0` to
 * omit the salt entry. */
static size_t build_argon2_block(
    uint8_t* block,
    const uint8_t* uuid,
    uint64_t memory,
    uint64_t iterations,
    uint32_t parallelism,
    uint32_t version,
    size_t salt_size) {
    uint8_t salt[32];
    memset(salt, 0xAB, sizeof(salt));
    uint8_t tmp[8];

    size_t n = put_u16(block, 0x0100);
    n += put_entry(block + n, 0x42, "$UUID", uuid, 16);
    if(salt_size > 0) {
        n += put_entry(block + n, 0x42, "S", salt, (uint32_t)salt_size);
    }
    put_u64(tmp, memory);
    n += put_entry(block + n, 0x05, "M", tmp, 8);
    put_u64(tmp, iterations);
    n += put_entry(block + n, 0x05, "I", tmp, 8);
    put_u32(tmp, parallelism);
    n += put_entry(block + n, 0x04, "P", tmp, 4);
    put_u32(tmp, version);
    n += put_entry(block + n, 0x04, "V", tmp, 4);
    block[n++] = 0;
    return n;
}

static void test_argon2id_parses(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(
        block, UUID_ARGON2ID, 64ULL * 1024ULL * 1024ULL, 2U, 2U, 0x13U, 32U);

    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseOk);
    assert(out.type == KDBXKdfTypeArgon2id);
    assert(out.memory_bytes == 64ULL * 1024ULL * 1024ULL);
    assert(out.iterations == 2U);
    assert(out.parallelism == 2U);
    assert(out.argon2_version == 0x13U);
    assert(out.salt_size == 32U);
}

static void test_argon2d_parses(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(
        block, UUID_ARGON2D, 8ULL * 1024ULL * 1024ULL, 1U, 4U, 0x10U, 32U);

    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseOk);
    assert(out.type == KDBXKdfTypeArgon2d);
    assert(out.argon2_version == 0x10U);
}

static void test_memory_not_multiple_of_1024_fails(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(block, UUID_ARGON2ID, 1024ULL * 1024ULL + 1U, 2U, 2U, 0x13U, 32U);
    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseInvalidArgon2Parameters);
}

static void test_zero_iterations_fails(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(block, UUID_ARGON2ID, 8ULL * 1024ULL * 1024ULL, 0U, 2U, 0x13U, 32U);
    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseInvalidArgon2Parameters);
}

static void test_zero_parallelism_fails(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(block, UUID_ARGON2ID, 8ULL * 1024ULL * 1024ULL, 2U, 0U, 0x13U, 32U);
    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseInvalidArgon2Parameters);
}

static void test_unknown_version_fails(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(block, UUID_ARGON2ID, 8ULL * 1024ULL * 1024ULL, 2U, 2U, 0x12U, 32U);
    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseInvalidArgon2Parameters);
}

static void test_too_little_memory_for_lanes_fails(void) {
    uint8_t block[512];
    /* 8 KiB of memory with 2 lanes: below the 8*parallelism minimum. */
    size_t n = build_argon2_block(block, UUID_ARGON2ID, 8ULL * 1024ULL, 2U, 2U, 0x13U, 32U);
    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseInvalidArgon2Parameters);
}

static void test_missing_salt_fails(void) {
    uint8_t block[512];
    size_t n = build_argon2_block(block, UUID_ARGON2ID, 8ULL * 1024ULL * 1024ULL, 2U, 2U, 0x13U, 0U);
    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseMissingSalt);
}

int main(void) {
    test_argon2id_parses();
    test_argon2d_parses();
    test_memory_not_multiple_of_1024_fails();
    test_zero_iterations_fails();
    test_zero_parallelism_fails();
    test_unknown_version_fails();
    test_too_little_memory_for_lanes_fails();
    test_missing_salt_fails();
    puts("kdf params ok");
    return 0;
}
