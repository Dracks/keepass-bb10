/*
 * Opens an arbitrary KDBX 4 database given on the command line and reports
 * per-stage timing. Intended for diagnosing real-world databases (for example
 * on-device test files) without hard-coding fixtures.
 *
 * Usage: test_open_db <path> <password>
 * Licensed under the MIT license.
 */

#include "kdbx/kdbx_parser.h"
#include "kdbx_inner_header.h"
#include "kdbx_model_loader.h"
#include "kdbx/sha2.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint8_t* data;
    size_t size;
    size_t capacity;
} PayloadBuffer;

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void composite_for_password(const char* password, uint8_t out[32]) {
    uint8_t first[32];
    sha256_Raw((const uint8_t*)password, strlen(password), first);
    sha256_Raw(first, sizeof(first), out);
    memset(first, 0, sizeof(first));
}

static bool collect_payload(const uint8_t* data, size_t size, void* context) {
    PayloadBuffer* buffer = context;

    if (size == 0U) {
        return true;
    }
    if (buffer->size > SIZE_MAX - size) {
        return false;
    }

    const size_t required = buffer->size + size;
    if (required > buffer->capacity) {
        size_t capacity = buffer->capacity > 0U ? buffer->capacity : 4096U;
        while (capacity < required) {
            if (capacity > SIZE_MAX / 2U) {
                capacity = required;
                break;
            }
            capacity *= 2U;
        }

        uint8_t* next = realloc(buffer->data, capacity);
        if (next == NULL) {
            return false;
        }
        buffer->data = next;
        buffer->capacity = capacity;
    }

    memcpy(buffer->data + buffer->size, data, size);
    buffer->size = required;
    return true;
}

static bool report_progress(uint64_t current, uint64_t total, void* context) {
    (void)context;
    static uint64_t last_reported_percent = 1000U;
    uint64_t percent = total > 0U ? (current * 100U) / total : 100U;
    if (percent / 10U != last_reported_percent / 10U) {
        last_reported_percent = percent;
        fprintf(stderr, "    kdf %llu/%llu (%llu%%)\n", (unsigned long long)current,
                (unsigned long long)total, (unsigned long long)percent);
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <path> <password>\n", argv[0]);
        return 2;
    }

    const char* path = argv[1];
    const char* password = argv[2];
    char error[256] = {0};
    double start = now_seconds();

    printf("opening %s\n", path);

    KDBXParser* parser = kdbx_parser_alloc();
    if (parser == NULL) {
        fprintf(stderr, "FAIL: parser alloc\n");
        return 1;
    }

    if (!kdbx_parser_process_file(parser, path)) {
        fprintf(stderr, "FAIL: process_file: %s\n", kdbx_parser_get_last_error(parser));
        kdbx_parser_free(parser);
        return 1;
    }
    const KDBXHeader* header = kdbx_parser_get_header(parser);
    printf("  header: version %u.%u, payload offset %zu (%.3fs)\n",
           (unsigned)header->version_major, (unsigned)header->version_minor,
           kdbx_parser_get_payload_offset(parser), now_seconds() - start);

    uint8_t composite[32];
    uint8_t cipher_key[32];
    uint8_t hmac_key[64];
    composite_for_password(password, composite);

    start = now_seconds();
    kdbx_parser_set_kdf_progress_callback(parser, report_progress, NULL);
    if (!kdbx_parser_derive_key_from_composite(parser, composite, sizeof(composite), cipher_key,
                                               sizeof(cipher_key), hmac_key, sizeof(hmac_key))) {
        fprintf(stderr, "FAIL: derive_key: %s\n", kdbx_parser_get_last_error(parser));
        kdbx_parser_free(parser);
        return 1;
    }
    printf("  kdf: %.3fs\n", now_seconds() - start);

    start = now_seconds();
    switch (kdbx_parser_verify_header(parser, hmac_key, sizeof(hmac_key))) {
    case KDBXHeaderVerifyOk:
        printf("  header verify: ok (%.3fs)\n", now_seconds() - start);
        break;
    case KDBXHeaderVerifyHmacMismatch:
        fprintf(stderr, "FAIL: wrong password (header HMAC mismatch)\n");
        kdbx_parser_free(parser);
        return 1;
    default:
        fprintf(stderr, "FAIL: header verify error\n");
        kdbx_parser_free(parser);
        return 1;
    }

    PayloadBuffer buffer = {0};
    start = now_seconds();
    if (!kdbx_parser_stream_payload(parser, cipher_key, sizeof(cipher_key), hmac_key,
                                    sizeof(hmac_key), collect_payload, &buffer)) {
        fprintf(stderr, "FAIL: stream_payload: %s\n", kdbx_parser_get_last_error(parser));
        kdbx_parser_free(parser);
        return 1;
    }
    printf("  decrypt/hmac: %zu bytes (%.3fs)\n", buffer.size, now_seconds() - start);

    KDBXInnerHeader inner;
    size_t xml_offset = 0U;
    start = now_seconds();
    if (!kdbx_inner_header_parse(buffer.data, buffer.size, &xml_offset, &inner, error,
                                 sizeof(error))) {
        fprintf(stderr, "FAIL: inner header: %s\n", error);
        kdbx_parser_free(parser);
        return 1;
    }

    KDBXProtectedStream protected_stream;
    if (!kdbx_inner_header_init_protected_stream(&inner, &protected_stream, error,
                                                 sizeof(error))) {
        fprintf(stderr, "FAIL: protected stream: %s\n", error);
        kdbx_parser_free(parser);
        return 1;
    }
    printf("  inner header: xml offset %zu (%.3fs)\n", xml_offset, now_seconds() - start);

    KDBXArena* arena = kdbx_arena_alloc(16U * 1024U, NULL, 0U);
    if (arena == NULL) {
        fprintf(stderr, "FAIL: arena alloc\n");
        kdbx_parser_free(parser);
        return 1;
    }

    KDBXGroup* root = NULL;
    start = now_seconds();
    if (!kdbx_model_loader_build((const char*)buffer.data + xml_offset, buffer.size - xml_offset,
                                 &protected_stream, arena, &root, error, sizeof(error))) {
        fprintf(stderr, "FAIL: model loader: %s\n", error);
        kdbx_arena_free(arena);
        kdbx_parser_free(parser);
        return 1;
    }
    printf("  model build: root '%s' (%.3fs)\n", root->name ? root->name : "(null)",
           now_seconds() - start);

    size_t groups = 0U;
    size_t entries = 0U;
    /* Count by walking children; enough for a diagnostic summary. */
    for (KDBXGroup* g = root->children; g != NULL; g = g->next) {
        groups++;
        for (KDBXEntry* e = g->entries; e != NULL; e = e->next) {
            entries++;
        }
    }
    printf("  top-level groups: %zu, entries: %zu\n", groups, entries);
    printf("PASS: opened %s\n", path);

    kdbx_group_free(root);
    kdbx_arena_free(arena);
    free(buffer.data);
    memset(composite, 0, sizeof(composite));
    memset(cipher_key, 0, sizeof(cipher_key));
    memset(hmac_key, 0, sizeof(hmac_key));
    kdbx_parser_free(parser);
    return 0;
}
