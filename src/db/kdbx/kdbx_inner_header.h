#pragma once

#include "kdbx_includes.h"
#include "kdbx_protected.h"

#define KDBX_INNER_HEADER_KEY_MAX 64U

typedef struct {
    uint32_t stream_id;
    uint8_t key[KDBX_INNER_HEADER_KEY_MAX];
    size_t key_size;
} KDBXInnerHeader;

/**
 * Parse the KDBX 4 inner header at the start of the decrypted payload.
 *
 * On success `*xml_offset` points at the first XML byte and `out` holds the
 * inner random-stream id and key. On failure `error` (when provided) receives a
 * human-readable message.
 */
bool kdbx_inner_header_parse(
    const uint8_t* payload,
    size_t payload_size,
    size_t* xml_offset,
    KDBXInnerHeader* out,
    char* error,
    size_t error_size);

/** Configure `stream` for the algorithm named by the parsed inner header. */
bool kdbx_inner_header_init_protected_stream(
    const KDBXInnerHeader* header,
    KDBXProtectedStream* stream,
    char* error,
    size_t error_size);
