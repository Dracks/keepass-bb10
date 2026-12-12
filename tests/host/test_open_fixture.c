#include "kdbx/kdbx_parser.h"
#include "kdbx_inner_header.h"
#include "kdbx_model_loader.h"
#include "kdbx/sha2.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t* data;
    size_t size;
    size_t capacity;
} PayloadBuffer;

static void composite_for_password(const char* password, uint8_t out[32]) {
    uint8_t first[32];
    sha256_Raw((const uint8_t*)password, strlen(password), first);
    sha256_Raw(first, sizeof(first), out);
}

static bool collect_payload(const uint8_t* data, size_t size, void* context) {
    PayloadBuffer* buffer = context;

    if(size == 0U) {
        return true;
    }
    if(buffer->size > SIZE_MAX - size) {
        return false;
    }

    const size_t required = buffer->size + size;
    if(required > buffer->capacity) {
        size_t capacity = buffer->capacity > 0U ? buffer->capacity : 4096U;
        while(capacity < required) {
            if(capacity > SIZE_MAX / 2U) {
                capacity = required;
                break;
            }
            capacity *= 2U;
        }

        uint8_t* next = realloc(buffer->data, capacity);
        if(next == NULL) {
            return false;
        }
        buffer->data = next;
        buffer->capacity = capacity;
    }

    memcpy(buffer->data + buffer->size, data, size);
    buffer->size = required;
    return true;
}

static KDBXGroup* find_child_group(KDBXGroup* parent, const char* name) {
    for(KDBXGroup* group = parent->children; group != NULL; group = group->next) {
        if(group->name != NULL && strcmp(group->name, name) == 0) {
            return group;
        }
    }
    return NULL;
}

static KDBXEntry* find_entry(KDBXGroup* group, const char* title) {
    for(KDBXEntry* entry = group->entries; entry != NULL; entry = entry->next) {
        if(entry->title != NULL && strcmp(entry->title, title) == 0) {
            return entry;
        }
    }
    return NULL;
}

static void verify_fixture(const char* path) {
    KDBXParser* parser = kdbx_parser_alloc();
    assert(parser != NULL);
    assert(kdbx_parser_process_file(parser, path));

    uint8_t composite[32];
    composite_for_password("testpass", composite);

    uint8_t cipher_key[32];
    uint8_t hmac_key[64];
    assert(kdbx_parser_derive_key_from_composite(
        parser, composite, sizeof(composite), cipher_key, sizeof(cipher_key), hmac_key,
        sizeof(hmac_key)));

    assert(kdbx_parser_verify_header(parser, hmac_key, sizeof(hmac_key)) == KDBXHeaderVerifyOk);

    /* The library wipes KDF parameters after a derivation, so a fresh parser
     * is needed to check that a wrong password fails the header HMAC. */
    {
        KDBXParser* wrong_parser = kdbx_parser_alloc();
        assert(wrong_parser != NULL);
        assert(kdbx_parser_process_file(wrong_parser, path));

        uint8_t bad_composite[32];
        uint8_t bad_cipher[32];
        uint8_t bad_hmac[64];
        composite_for_password("wrong", bad_composite);
        assert(kdbx_parser_derive_key_from_composite(
            wrong_parser, bad_composite, sizeof(bad_composite), bad_cipher, sizeof(bad_cipher),
            bad_hmac, sizeof(bad_hmac)));
        assert(kdbx_parser_verify_header(wrong_parser, bad_hmac, sizeof(bad_hmac)) ==
               KDBXHeaderVerifyHmacMismatch);

        memset(bad_composite, 0, sizeof(bad_composite));
        memset(bad_cipher, 0, sizeof(bad_cipher));
        memset(bad_hmac, 0, sizeof(bad_hmac));
        kdbx_parser_free(wrong_parser);
    }

    PayloadBuffer buffer = {0};
    assert(kdbx_parser_stream_payload(
        parser, cipher_key, sizeof(cipher_key), hmac_key, sizeof(hmac_key), collect_payload,
        &buffer));
    assert(buffer.data != NULL);
    assert(buffer.size > 0U);

    KDBXInnerHeader inner;
    size_t xml_offset = 0U;
    char error[256];
    assert(kdbx_inner_header_parse(
        buffer.data, buffer.size, &xml_offset, &inner, error, sizeof(error)));
    assert(xml_offset < buffer.size);

    KDBXProtectedStream protected_stream;
    assert(kdbx_inner_header_init_protected_stream(
        &inner, &protected_stream, error, sizeof(error)));

    KDBXArena* arena = kdbx_arena_alloc(16U * 1024U, NULL, 0U);
    assert(arena != NULL);

    KDBXGroup* root = NULL;
    assert(kdbx_model_loader_build(
        (const char*)buffer.data + xml_offset,
        buffer.size - xml_offset,
        &protected_stream,
        arena,
        &root,
        error,
        sizeof(error)));
    assert(root != NULL);
    assert(strcmp(root->name, "Root") == 0);

    KDBXGroup* internet = find_child_group(root, "Internet");
    assert(internet != NULL);

    KDBXEntry* example = find_entry(internet, "Example");
    assert(example != NULL);
    assert(strcmp(example->username, "alice") == 0);
    assert(strcmp(example->password, "s3cret!") == 0);
    assert(strcmp(example->url, "https://example.com") == 0);
    assert(strcmp(example->notes, "hello notes") == 0);

    kdbx_group_free(root);
    kdbx_arena_free(arena);
    printf("  opened %s (%zu-byte payload)\n", path, buffer.size);

    free(buffer.data);
    memset(cipher_key, 0, sizeof(cipher_key));
    memset(hmac_key, 0, sizeof(hmac_key));
    memset(composite, 0, sizeof(composite));
    kdbx_parser_free(parser);
}

int main(void) {
    printf("argon2id (Argon2id KDF):\n");
    verify_fixture("../data/kdbx4-argon2id.kdbx");
    printf("aes:\n");
    verify_fixture("../data/kdbx4-aes.kdbx");
    puts("open fixture ok");
    return 0;
}
