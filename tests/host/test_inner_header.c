#include "kdbx_inner_header.h"
#include "kdbx_protected.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* XML = "<KeePassFile/>";

static size_t put_u32(uint8_t* p, uint32_t v) {
    p[0] = v;
    p[1] = v >> 8;
    p[2] = v >> 16;
    p[3] = v >> 24;
    return 4;
}

static size_t put_item(uint8_t* p, uint8_t type, const uint8_t* value, uint32_t size) {
    p[0] = type;
    put_u32(p + 1, size);
    if(size > 0) {
        memcpy(p + 5, value, size);
    }
    return 5 + size;
}

/* Builds the standard inner header used by the success tests. */
static size_t build_payload(uint8_t* payload, uint32_t stream_id) {
    uint8_t key[32];
    for(size_t i = 0; i < sizeof(key); ++i) key[i] = (uint8_t)(0x01 + i);
    uint8_t stream_bytes[4];
    put_u32(stream_bytes, stream_id);
    uint8_t binary[3] = {0xAA, 0xBB, 0xCC};

    size_t n = 0;
    n += put_item(payload + n, 1, stream_bytes, 4);
    n += put_item(payload + n, 2, key, 32);
    n += put_item(payload + n, 3, binary, 3);
    n += put_item(payload + n, 0, NULL, 0);
    memcpy(payload + n, XML, strlen(XML));
    n += strlen(XML);
    return n;
}

static size_t base64_encode(const uint8_t* in, size_t in_size, char* out) {
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    size_t i = 0;
    while(i + 3 <= in_size) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = table[v & 63];
        i += 3;
    }
    if(in_size - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if(in_size - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

static void test_parse_success(void) {
    uint8_t payload[256];
    const size_t payload_size = build_payload(payload, 3);

    KDBXInnerHeader header;
    size_t xml_offset = 0;
    char error[160];
    assert(kdbx_inner_header_parse(
        payload, payload_size, &xml_offset, &header, error, sizeof(error)));
    assert(header.stream_id == 3);
    assert(header.key_size == 32);
    assert(xml_offset == payload_size - strlen(XML));
    assert(memcmp(payload + xml_offset, XML, strlen(XML)) == 0);

    KDBXProtectedStream stream;
    assert(kdbx_inner_header_init_protected_stream(&header, &stream, error, sizeof(error)));
}

static void test_protected_round_trip(void) {
    uint8_t payload[256];
    const size_t payload_size = build_payload(payload, 3);

    KDBXInnerHeader header;
    size_t xml_offset = 0;
    char error[160];
    assert(kdbx_inner_header_parse(
        payload, payload_size, &xml_offset, &header, error, sizeof(error)));

    KDBXProtectedStream decode_stream;
    assert(kdbx_inner_header_init_protected_stream(&header, &decode_stream, error, sizeof(error)));

    KDBXProtectedStream encode_stream;
    assert(kdbx_inner_header_init_protected_stream(&header, &encode_stream, error, sizeof(error)));

    const char* secret = "secret";
    uint8_t cipher[16];
    memcpy(cipher, secret, strlen(secret));
    assert(kdbx_protected_stream_apply(&encode_stream, cipher, strlen(secret)));

    char encoded[32];
    base64_encode(cipher, strlen(secret), encoded);

    char* decoded = NULL;
    size_t decoded_size = 0;
    assert(kdbx_protected_value_decode(&decode_stream, encoded, &decoded, &decoded_size));
    assert(decoded_size == strlen(secret));
    assert(memcmp(decoded, secret, decoded_size) == 0);
    free(decoded);
}

static void test_truncated_item_fails(void) {
    uint8_t payload[16];
    payload[0] = 2;
    put_u32(payload + 1, 32);
    /* Only 4 key bytes present, length claims 32. */
    memset(payload + 5, 0, 4);

    KDBXInnerHeader header;
    size_t xml_offset = 0;
    char error[160];
    assert(!kdbx_inner_header_parse(
        payload, 9, &xml_offset, &header, error, sizeof(error)));
    assert(strlen(error) > 0);
}

static void test_unknown_stream_id_fails_init(void) {
    for(uint32_t id = 1; id <= 4; id += 3) {
        uint8_t payload[256];
        const size_t payload_size = build_payload(payload, id);

        KDBXInnerHeader header;
        size_t xml_offset = 0;
        char error[160];
        assert(kdbx_inner_header_parse(
            payload, payload_size, &xml_offset, &header, error, sizeof(error)));
        assert(header.stream_id == id);

        KDBXProtectedStream stream;
        assert(!kdbx_inner_header_init_protected_stream(&header, &stream, error, sizeof(error)));
        assert(strlen(error) > 0);
    }
}

static void test_oversized_key_fails(void) {
    uint8_t payload[128];
    uint8_t key[65];
    memset(key, 0x5A, sizeof(key));
    uint8_t stream_bytes[4];
    put_u32(stream_bytes, 3);

    size_t n = 0;
    n += put_item(payload + n, 1, stream_bytes, 4);
    n += put_item(payload + n, 2, key, 65);
    n += put_item(payload + n, 0, NULL, 0);

    KDBXInnerHeader header;
    size_t xml_offset = 0;
    char error[160];
    assert(!kdbx_inner_header_parse(
        payload, n, &xml_offset, &header, error, sizeof(error)));
    assert(strlen(error) > 0);
}

int main(void) {
    test_parse_success();
    test_protected_round_trip();
    test_truncated_item_fails();
    test_unknown_stream_id_fails_init();
    test_oversized_key_fails();
    puts("inner header ok");
    return 0;
}
