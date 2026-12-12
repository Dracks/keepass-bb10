#include "kdbx_parser.h"
#include "aes.h"
#include "hmac.h"
#include "sha2.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const uint8_t UUID_AES256[16] = {
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50,
    0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF};
static const uint8_t UUID_AES_KDF[16] = {
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60,
    0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA};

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

static size_t put_field(uint8_t* p, uint8_t id, const uint8_t* value, uint32_t size) {
    p[0] = id;
    put_u32(p + 1, size);
    memcpy(p + 5, value, size);
    return 5 + size;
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

static void write_all(int fd, const uint8_t* data, size_t size) {
    assert(write(fd, data, size) == (ssize_t)size);
}

/* Builds a complete KDBX 4 header (fields + hash + HMAC) into `out`. */
static void build_header(uint8_t* out, size_t* out_size, uint8_t master_seed[32],
                         uint8_t iv[16], uint8_t salt[32], const uint8_t hmac_key[64]) {
    uint8_t dict[256];
    uint8_t tmp[8];
    size_t dn = put_u16(dict, 0x0100);
    dn += put_entry(dict + dn, 0x42, "$UUID", UUID_AES_KDF, 16);
    dn += put_entry(dict + dn, 0x42, "S", salt, 32);
    put_u64(tmp, 1U);
    dn += put_entry(dict + dn, 0x05, "R", tmp, 8);
    dict[dn++] = 0;

    uint8_t zero4[4] = {0, 0, 0, 0};
    size_t n = 0;
    put_u32(out + n, 0x9AA2D903U);
    n += 4;
    put_u32(out + n, 0xB54BFB67U);
    n += 4;
    put_u32(out + n, 0x00040000U);
    n += 4;
    n += put_field(out + n, 2, UUID_AES256, 16);
    n += put_field(out + n, 3, zero4, 4);
    n += put_field(out + n, 4, master_seed, 32);
    n += put_field(out + n, 7, iv, 16);
    n += put_field(out + n, 11, dict, (uint32_t)dn);
    n += put_field(out + n, 0, zero4, 4);

    const size_t header_size = n;
    sha256_Raw(out, header_size, out + n);
    n += 32;

    uint8_t hmac_material[72];
    uint8_t header_hmac_key[64];
    memset(hmac_material, 0xFF, 8U);
    memcpy(hmac_material + 8, hmac_key, 64U);
    sha512_Raw(hmac_material, sizeof(hmac_material), header_hmac_key);
    hmac_sha256(header_hmac_key, sizeof(header_hmac_key), out, (uint32_t)header_size, out + n);
    n += 32;

    *out_size = n;
}

static KDBXParser* open_header(const uint8_t* file, size_t file_size, char path[32]) {
    strcpy(path, "/tmp/kdbx-header-XXXXXX");
    int fd = mkstemp(path);
    assert(fd >= 0);
    write_all(fd, file, file_size);
    close(fd);

    KDBXParser* parser = kdbx_parser_alloc();
    assert(parser != NULL);
    assert(kdbx_parser_process_file(parser, path));
    return parser;
}

static void test_header_verifies(void) {
    uint8_t file[1024];
    size_t file_size;
    uint8_t master_seed[32] = {0x11};
    uint8_t iv[16] = {0x22};
    uint8_t salt[32] = {0x33};
    uint8_t hmac_key[64] = {0x44};
    build_header(file, &file_size, master_seed, iv, salt, hmac_key);

    char path[32];
    KDBXParser* parser = open_header(file, file_size, path);
    assert(kdbx_parser_verify_header(parser, hmac_key, 64) == KDBXHeaderVerifyOk);
    kdbx_parser_free(parser);
    unlink(path);
}

static void test_header_hash_mismatch(void) {
    uint8_t file[1024];
    size_t file_size;
    uint8_t master_seed[32] = {0x11};
    uint8_t iv[16] = {0x22};
    uint8_t salt[32] = {0x33};
    uint8_t hmac_key[64] = {0x44};
    build_header(file, &file_size, master_seed, iv, salt, hmac_key);

    /* Flip the last header byte (part of the end-of-header marker value). */
    file[file_size - 64 - 1] ^= 0xFF;

    char path[32];
    KDBXParser* parser = open_header(file, file_size, path);
    assert(kdbx_parser_verify_header(parser, hmac_key, 64) == KDBXHeaderVerifyHashMismatch);
    kdbx_parser_free(parser);
    unlink(path);
}

static void test_header_hmac_mismatch(void) {
    uint8_t file[1024];
    size_t file_size;
    uint8_t master_seed[32] = {0x11};
    uint8_t iv[16] = {0x22};
    uint8_t salt[32] = {0x33};
    uint8_t hmac_key[64] = {0x44};
    build_header(file, &file_size, master_seed, iv, salt, hmac_key);

    /* Keep the SHA-256 intact, corrupt only the trailing stored HMAC. */
    file[file_size - 1] ^= 0xFF;

    char path[32];
    KDBXParser* parser = open_header(file, file_size, path);
    assert(kdbx_parser_verify_header(parser, hmac_key, 64) == KDBXHeaderVerifyHmacMismatch);
    kdbx_parser_free(parser);
    unlink(path);
}

static void test_invalid_arguments(void) {
    uint8_t file[1024];
    size_t file_size;
    uint8_t master_seed[32] = {0x11};
    uint8_t iv[16] = {0x22};
    uint8_t salt[32] = {0x33};
    uint8_t hmac_key[64] = {0x44};
    build_header(file, &file_size, master_seed, iv, salt, hmac_key);

    char path[32];
    KDBXParser* parser = open_header(file, file_size, path);
    assert(kdbx_parser_verify_header(parser, hmac_key, 63) == KDBXHeaderVerifyInvalidArgument);
    assert(kdbx_parser_verify_header(parser, NULL, 64) == KDBXHeaderVerifyInvalidArgument);
    kdbx_parser_free(parser);
    unlink(path);
}

static void test_composite_key_derivation(void) {
    uint8_t file[1024];
    size_t file_size;
    uint8_t master_seed[32];
    uint8_t iv[16] = {0x22};
    uint8_t salt[32];
    uint8_t hmac_key[64] = {0x44};
    for(size_t i = 0; i < sizeof(master_seed); ++i) master_seed[i] = (uint8_t)(0x50 + i);
    for(size_t i = 0; i < sizeof(salt); ++i) salt[i] = (uint8_t)(0x80 + i);
    build_header(file, &file_size, master_seed, iv, salt, hmac_key);

    uint8_t composite[32];
    for(size_t i = 0; i < sizeof(composite); ++i) composite[i] = (uint8_t)(0xA0 + i);

    char path[32];
    KDBXParser* parser = open_header(file, file_size, path);

    uint8_t cipher_key[32];
    uint8_t parser_hmac_key[64];
    assert(kdbx_parser_derive_key_from_composite(
        parser, composite, sizeof(composite), cipher_key, sizeof(cipher_key),
        parser_hmac_key, sizeof(parser_hmac_key)));

    /* Reference: one AES-256 round over the composite, then SHA-256. */
    uint8_t block[32];
    memcpy(block, composite, sizeof(block));
    aes_encrypt_ctx aes_ctx;
    assert(aes_encrypt_key256(salt, &aes_ctx) == 0);
    assert(aes_encrypt(block, block, &aes_ctx) == 0);
    assert(aes_encrypt(block + 16, block + 16, &aes_ctx) == 0);

    uint8_t transformed[32];
    sha256_Raw(block, sizeof(block), transformed);

    uint8_t material[65];
    memcpy(material, master_seed, 32);
    memcpy(material + 32, transformed, 32);
    material[64] = 1;

    uint8_t expected_cipher[32];
    uint8_t expected_hmac[64];
    sha256_Raw(material, 64, expected_cipher);
    sha512_Raw(material, sizeof(material), expected_hmac);

    assert(memcmp(cipher_key, expected_cipher, sizeof(cipher_key)) == 0);
    assert(memcmp(parser_hmac_key, expected_hmac, sizeof(parser_hmac_key)) == 0);

    kdbx_parser_free(parser);
    unlink(path);
}

int main(void) {
    test_header_verifies();
    test_header_hash_mismatch();
    test_header_hmac_mismatch();
    test_invalid_arguments();
    test_composite_key_derivation();
    puts("header verify ok");
    return 0;
}
