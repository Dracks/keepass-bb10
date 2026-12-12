#include "kdbx_inner_header.h"

#include <string.h>

#define KDBX_INNER_HEADER_ITEM_END   0U
#define KDBX_INNER_HEADER_ITEM_STREAM 1U
#define KDBX_INNER_HEADER_ITEM_KEY    2U
#define KDBX_INNER_HEADER_ITEM_BINARY 3U

static void kdbx_inner_header_set_error(char* error, size_t error_size, const char* message) {
    if(error != NULL && error_size > 0U) {
        strncpy(error, message, error_size - 1U);
        error[error_size - 1U] = '\0';
    }
}

static void kdbx_inner_header_clear_error(char* error, size_t error_size) {
    if(error != NULL && error_size > 0U) {
        error[0] = '\0';
    }
}

static uint32_t kdbx_inner_header_read_u32(const uint8_t* p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

bool kdbx_inner_header_parse(
    const uint8_t* payload,
    size_t payload_size,
    size_t* xml_offset,
    KDBXInnerHeader* out,
    char* error,
    size_t error_size) {
    size_t pos = 0U;

    kdbx_inner_header_clear_error(error, error_size);

    if(xml_offset != NULL) {
        *xml_offset = 0U;
    }
    if(out != NULL) {
        memset(out, 0, sizeof(*out));
    }

    if(payload == NULL || out == NULL || xml_offset == NULL) {
        kdbx_inner_header_set_error(error, error_size, "The KDBX 4 inner header is invalid.");
        return false;
    }

    while(true) {
        if(pos > payload_size || (payload_size - pos) < 5U) {
            kdbx_inner_header_set_error(error, error_size, "The KDBX 4 inner header is truncated.");
            return false;
        }

        const uint8_t type = payload[pos];
        const uint32_t length = kdbx_inner_header_read_u32(payload + pos + 1U);
        pos += 5U;

        if(length > (payload_size - pos)) {
            kdbx_inner_header_set_error(error, error_size, "The KDBX 4 inner header is truncated.");
            return false;
        }

        switch(type) {
        case KDBX_INNER_HEADER_ITEM_END:
            if(length != 0U) {
                kdbx_inner_header_set_error(
                    error, error_size, "The KDBX 4 inner header end marker is invalid.");
                return false;
            }
            *xml_offset = pos;
            return true;

        case KDBX_INNER_HEADER_ITEM_STREAM:
            if(length != 4U) {
                kdbx_inner_header_set_error(
                    error, error_size, "The KDBX 4 inner header stream id is invalid.");
                return false;
            }
            out->stream_id = kdbx_inner_header_read_u32(payload + pos);
            break;

        case KDBX_INNER_HEADER_ITEM_KEY:
            if(length == 0U || length > KDBX_INNER_HEADER_KEY_MAX) {
                kdbx_inner_header_set_error(
                    error, error_size, "The KDBX 4 inner header key is invalid.");
                return false;
            }
            memcpy(out->key, payload + pos, length);
            out->key_size = length;
            break;

        case KDBX_INNER_HEADER_ITEM_BINARY:
        default:
            /* Binary items and unknown items are skipped for forward compatibility. */
            break;
        }

        pos += length;
    }
}

bool kdbx_inner_header_init_protected_stream(
    const KDBXInnerHeader* header,
    KDBXProtectedStream* stream,
    char* error,
    size_t error_size) {
    kdbx_inner_header_clear_error(error, error_size);

    if(header == NULL || stream == NULL) {
        kdbx_inner_header_set_error(error, error_size, "The KDBX 4 inner header is invalid.");
        return false;
    }

    switch(header->stream_id) {
    case 0U:
        kdbx_protected_stream_reset(stream);
        return true;

    case KDBXProtectedStreamSalsa20:
        if(!kdbx_protected_stream_init(
               stream, KDBXProtectedStreamSalsa20, header->key, header->key_size)) {
            kdbx_inner_header_set_error(
                error, error_size, "Unable to initialize the Salsa20 protected stream.");
            return false;
        }
        return true;

    case KDBXProtectedStreamChaCha20:
        if(!kdbx_protected_stream_init(
               stream, KDBXProtectedStreamChaCha20, header->key, header->key_size)) {
            kdbx_inner_header_set_error(
                error, error_size, "Unable to initialize the ChaCha20 protected stream.");
            return false;
        }
        return true;

    default:
        kdbx_inner_header_set_error(
            error, error_size, "Unsupported KDBX 4 inner random stream id.");
        return false;
    }
}
