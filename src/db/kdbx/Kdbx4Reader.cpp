/*
 * Kdbx4Reader.cpp
 *
 * Read-only KDBX 4 loader built on the vendored FlipPass kdbx engine.
 * Licensed under the MIT license.
 */

#include "Kdbx4Reader.h"

#include "db/v4/ProgressBoundsV4.h"
#include "db/v4/PwDatabaseV4.h"
#include "db/v4/PwEntryV4.h"
#include "db/v4/PwGroupV4.h"
#include "db/PwUuid.h"
#include "util/Util.h"

#include <QElapsedTimer>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "kdbx/kdbx_parser.h"
#include "kdbx/kdbx_arena.h"
#include "kdbx/kdbx_data.h"
#include "kdbx/kdbx_kdf_params.h"
#include "kdbx_inner_header.h"
#include "kdbx_model_loader.h"
}

namespace {

struct PayloadBuffer {
    uint8_t* data;
    size_t size;
    size_t capacity;
};

struct KdfProgressContext {
    ProgressObserver* progress;
    bool targetSet;
};

struct ReadCleanup {
    KDBXParser* parser;
    KDBXArena* arena;
    KDBXGroup* root;
    PayloadBuffer* payload;
    uint8_t* cipherKey;
    uint8_t* hmacKey;

    ~ReadCleanup() {
        if (root) {
            kdbx_group_free(root);
        }
        if (arena) {
            kdbx_arena_free(arena);
        }
        if (payload && payload->data) {
            memset(payload->data, 0, payload->size);
            free(payload->data);
            payload->data = NULL;
            payload->size = 0;
            payload->capacity = 0;
        }
        if (cipherKey) {
            memset(cipherKey, 0, 32);
        }
        if (hmacKey) {
            memset(hmacKey, 0, 64);
        }
        if (parser) {
            kdbx_parser_free(parser);
        }
    }
};

static bool collect_payload(const uint8_t* data, size_t size, void* context) {
    PayloadBuffer* buffer = static_cast<PayloadBuffer*>(context);

    if (size == 0) {
        return true;
    }
    if (!buffer || buffer->size > (size_t)KDBX_MAX_PAYLOAD_SIZE ||
        size > (size_t)KDBX_MAX_PAYLOAD_SIZE - buffer->size) {
        return false;
    }

    const size_t required = buffer->size + size;
    if (required > buffer->capacity) {
        size_t capacity = buffer->capacity > 0 ? buffer->capacity : 4096;
        while (capacity < required) {
            if (capacity > ((size_t)KDBX_MAX_PAYLOAD_SIZE) / 2) {
                capacity = required;
                break;
            }
            capacity *= 2;
        }

        uint8_t* next = static_cast<uint8_t*>(realloc(buffer->data, capacity));
        if (!next) {
            return false;
        }
        buffer->data = next;
        buffer->capacity = capacity;
    }

    memcpy(buffer->data + buffer->size, data, size);
    buffer->size = required;
    return true;
}

static bool report_kdf_progress(uint64_t current, uint64_t total, void* context) {
    KdfProgressContext* ctx = static_cast<KdfProgressContext*>(context);
    if (!ctx || !ctx->progress) {
        return true;
    }

    // Argon2 reports only 0/1 around one long hash. Keep the system dialog in
    // its indefinite (spinning) state instead of freezing a 0% progress bar.
    if (total <= 1) {
        return true;
    }

    const quint32 max = total > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (quint32)total;
    if (!ctx->targetSet) {
        ctx->progress->setPhaseProgressRawTarget(max);
        ctx->targetSet = true;
    }

    const quint32 value = current > (uint64_t)max ? max : (quint32)current;
    ctx->progress->setProgress(value);
    return true;
}

static QString parser_error(KDBXParser* parser, const char* fallback) {
    const char* message = parser ? kdbx_parser_get_last_error(parser) : NULL;
    if (message && message[0] != '\0') {
        return QString::fromUtf8(message);
    }
    return QString::fromUtf8(fallback);
}

static bool looks_like_resource_error(const QString& message) {
    return message.contains("RAM", Qt::CaseInsensitive) ||
           message.contains("memory", Qt::CaseInsensitive) ||
           message.contains("Argon2", Qt::CaseInsensitive);
}

static PwUuid uuid_from_base64(const char* value) {
    PwUuid uuid = PwUuid::fromBase64(QString::fromUtf8(value ? value : ""));
    if (uuid.isEmpty() || uuid.isAllZero()) {
        uuid = PwUuid::create();
    }
    return uuid;
}

static QString string_from_utf8(const char* value) {
    return QString::fromUtf8(value ? value : "");
}

static PwGroupV4* map_group(const KDBXGroup* group, PwDatabaseV4* database) {
    if (!group) {
        return NULL;
    }

    PwGroupV4* mapped = new PwGroupV4();
    if (!mapped) {
        return NULL;
    }

    mapped->setUuid(uuid_from_base64(group->uuid));
    mapped->setName(string_from_utf8(group->name));
    mapped->setIconId(group->icon_id);
    mapped->setDatabase(database);

    for (const KDBXEntry* source = group->entries; source; source = source->next) {
        PwEntryV4* entry = new PwEntryV4();
        if (!entry) {
            delete mapped;
            return NULL;
        }

        entry->setUuid(uuid_from_base64(source->uuid));
        entry->setTitle(string_from_utf8(source->title));
        entry->setUserName(string_from_utf8(source->username));
        entry->setPassword(string_from_utf8(source->password));
        entry->setUrl(string_from_utf8(source->url));
        entry->setNotes(string_from_utf8(source->notes));
        entry->setIconId(source->icon_id);

        for (const KDBXCustomField* field = kdbx_entry_get_custom_fields(source); field;
             field = field->next) {
            if (!field->key || !field->value) {
                continue;
            }
            entry->setExtraField(
                NULL,
                QString::fromUtf8(field->key),
                QString::fromUtf8(field->value),
                field->protected_value);
        }

        mapped->addEntry(entry);
    }

    for (const KDBXGroup* child = group->children; child; child = child->next) {
        PwGroupV4* mappedChild = map_group(child, database);
        if (!mappedChild) {
            delete mapped;
            return NULL;
        }
        mapped->addSubGroup(mappedChild);
    }

    return mapped;
}

} // namespace

Kdbx4ReadResult Kdbx4Reader::read(const QString& filePath,
                                  const QByteArray& compositeKey,
                                  PwDatabaseV4* database,
                                  ProgressObserver* progress) {
    Kdbx4ReadResult result;
    QElapsedTimer timer;
    timer.start();

    if (compositeKey.size() != 32) {
        result.status = Kdbx4ReadResult::FormatError;
        result.message = QString::fromUtf8("Invalid database key.");
        return result;
    }

    KDBXParser* parser = kdbx_parser_alloc();
    PayloadBuffer payload = {NULL, 0, 0};
    uint8_t cipherKey[32];
    uint8_t hmacKey[64];
    memset(cipherKey, 0, sizeof(cipherKey));
    memset(hmacKey, 0, sizeof(hmacKey));

    ReadCleanup cleanup;
    cleanup.parser = parser;
    cleanup.arena = NULL;
    cleanup.root = NULL;
    cleanup.payload = &payload;
    cleanup.cipherKey = cipherKey;
    cleanup.hmacKey = hmacKey;

    if (!parser) {
        result.status = Kdbx4ReadResult::ResourceError;
        result.message = QString::fromUtf8("Not enough memory to open this database.");
        return result;
    }

    const QByteArray nativePath = filePath.toUtf8();
    if (!kdbx_parser_process_file(parser, nativePath.constData())) {
        result.status = Kdbx4ReadResult::FormatError;
        result.message = parser_error(parser, "The database header is damaged.");
        return result;
    }
    LOG("KDBX4: header parsed at %lld ms", (long long)timer.elapsed());

    if (progress) {
        // AES-KDF reports its round counter, so show a definite progress bar.
        // Argon2 is a single long hash; leave the dialog in its indefinite
        // (activity indicator) state instead of a frozen 0% bar.
        const KDBXHeader* header = kdbx_parser_get_header(parser);
        KDBXKdfParameters params;
        if (header &&
            kdbx_kdf_parameters_parse(header->kdf_parameters,
                                      header->kdf_parameters_size,
                                      &params) == KDBXKdfParseOk &&
            params.type == KDBXKdfTypeAes && params.rounds > 1) {
            progress->setPhaseProgressBounds(UNLOCK_PROGRESS_KEY_TRANSFORM);
        }
    }

    KdfProgressContext kdfProgress = {progress, false};
    kdbx_parser_set_kdf_progress_callback(parser, report_kdf_progress, &kdfProgress);

    if (!kdbx_parser_derive_key_from_composite(
            parser,
            reinterpret_cast<const uint8_t*>(compositeKey.constData()),
            (size_t)compositeKey.size(),
            cipherKey,
            sizeof(cipherKey),
            hmacKey,
            sizeof(hmacKey))) {
        const QString message = parser_error(parser, "Unable to derive the database key.");
        result.status = looks_like_resource_error(message) ? Kdbx4ReadResult::ResourceError :
                                                             Kdbx4ReadResult::FormatError;
        result.message = message;
        return result;
    }
    LOG("KDBX4: key derived at %lld ms", (long long)timer.elapsed());

    switch (kdbx_parser_verify_header(parser, hmacKey, sizeof(hmacKey))) {
    case KDBXHeaderVerifyOk:
        break;
    case KDBXHeaderVerifyHmacMismatch:
        result.status = Kdbx4ReadResult::InvalidCredentials;
        result.message = QString::fromUtf8("Wrong password or key file.");
        return result;
    case KDBXHeaderVerifyHashMismatch:
    case KDBXHeaderVerifyIoError:
    case KDBXHeaderVerifyInvalidArgument:
    default:
        result.status = Kdbx4ReadResult::FormatError;
        result.message = QString::fromUtf8("The database header is damaged.");
        return result;
    }
    LOG("KDBX4: header verified at %lld ms", (long long)timer.elapsed());

    if (progress) {
        progress->setPhaseProgressBounds(UNLOCK_PROGRESS_DECRYPTION);
    }

    if (!kdbx_parser_stream_payload(
            parser,
            cipherKey,
            sizeof(cipherKey),
            hmacKey,
            sizeof(hmacKey),
            collect_payload,
            &payload)) {
        const QString message = parser_error(parser, "Unable to decrypt the database.");
        result.status = looks_like_resource_error(message) ? Kdbx4ReadResult::ResourceError :
                                                             Kdbx4ReadResult::FormatError;
        result.message = message;
        return result;
    }
    LOG("KDBX4: payload decrypted at %lld ms (%d bytes)",
        (long long)timer.elapsed(), (int)payload.size);

    KDBXInnerHeader inner;
    size_t xmlOffset = 0;
    char error[256];
    if (!kdbx_inner_header_parse(
            payload.data, payload.size, &xmlOffset, &inner, error, sizeof(error))) {
        result.status = Kdbx4ReadResult::FormatError;
        result.message = QString::fromUtf8(error);
        return result;
    }

    KDBXProtectedStream protectedStream;
    if (!kdbx_inner_header_init_protected_stream(
            &inner, &protectedStream, error, sizeof(error))) {
        result.status = Kdbx4ReadResult::FormatError;
        result.message = QString::fromUtf8(error);
        return result;
    }
    LOG("KDBX4: inner header parsed at %lld ms (xml offset %d)",
        (long long)timer.elapsed(), (int)xmlOffset);

    if (progress) {
        progress->setPhaseProgressBounds(UNLOCK_PROGRESS_XML_PARSING);
    }

    const size_t xmlSize = payload.size - xmlOffset;
    KDBXArena* arena = kdbx_arena_alloc(16 * 1024, NULL, xmlSize * 2 + 1024 * 1024);
    cleanup.arena = arena;
    if (!arena) {
        result.status = Kdbx4ReadResult::ResourceError;
        result.message = QString::fromUtf8("Not enough memory to open this database.");
        return result;
    }

    KDBXGroup* cRoot = NULL;
    if (!kdbx_model_loader_build(
            reinterpret_cast<const char*>(payload.data) + xmlOffset,
            xmlSize,
            &protectedStream,
            arena,
            &cRoot,
            error,
            sizeof(error))) {
        cleanup.root = cRoot;
        const bool resource = kdbx_arena_budget_failed(arena);
        result.status = resource ? Kdbx4ReadResult::ResourceError : Kdbx4ReadResult::FormatError;
        result.message = resource ? QString::fromUtf8("Not enough memory to open this database.") :
                                    QString::fromUtf8(error);
        return result;
    }
    cleanup.root = cRoot;
    LOG("KDBX4: XML model built at %lld ms", (long long)timer.elapsed());

    PwGroupV4* qtRoot = map_group(cRoot, database);
    if (!qtRoot) {
        result.status = Kdbx4ReadResult::ResourceError;
        result.message = QString::fromUtf8("Not enough memory to open this database.");
        return result;
    }

    /* The Qt model is independent of the arena; release the C tree now. */
    kdbx_group_free(cRoot);
    cleanup.root = NULL;
    kdbx_arena_free(arena);
    cleanup.arena = NULL;
    LOG("KDBX4: Qt model mapped at %lld ms", (long long)timer.elapsed());

    result.status = Kdbx4ReadResult::Success;
    result.rootGroup = qtRoot;
    return result;
}
