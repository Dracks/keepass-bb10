#pragma once

#include <QtGlobal>

/*
 * Progress percentage bounds for the KDBX read/unlock and save pipelines.
 * Shared by the legacy V4 path in PwDatabaseV4.cpp and the Kdbx4Reader adapter.
 */

// DB unlock stages progress percentage
extern const quint8 UNLOCK_PROGRESS_KEY_TRANSFORM[];
extern const quint8 UNLOCK_PROGRESS_DECRYPTION[];
extern const quint8 UNLOCK_PROGRESS_READ_BLOCKS[];
extern const quint8 UNLOCK_PROGRESS_GZIP_INFLATE[];
extern const quint8 UNLOCK_PROGRESS_XML_PARSING[];

// DB save stages progress percentage
extern const quint8 SAVE_PROGRESS_KEY_TRANSFORM[];
extern const quint8 SAVE_PROGRESS_XML_WRITING[];
extern const quint8 SAVE_PROGRESS_GZIP_DEFLATE[];
extern const quint8 SAVE_PROGRESS_WRITE_BLOCKS[];
extern const quint8 SAVE_PROGRESS_ENCRYPTION[];
