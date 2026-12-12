#pragma once

#include "kdbx/kdbx_arena.h"
#include "kdbx/kdbx_data.h"
#include "kdbx/kdbx_protected.h"

/**
 * Walk the decrypted KDBX 4 XML document and build the group/entry model in
 * `arena`.
 *
 * `protected_stream` must already be initialized for the database's inner
 * random stream; it is advanced for every protected value, including values
 * inside <History> or skipped sections, so callers can keep using it
 * afterwards. On success `*out_root` owns the tree (nodes live in `arena`). On
 * failure `*out_root` is NULL, all loaded values are cleared, and `error`
 * receives a human-readable message.
 */
bool kdbx_model_loader_build(
    const char* xml,
    size_t xml_size,
    KDBXProtectedStream* protected_stream,
    KDBXArena* arena,
    KDBXGroup** out_root,
    char* error,
    size_t error_size);
