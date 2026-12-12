#pragma once

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef EXT_PATH
#define EXT_PATH(path) (path)
#endif

#ifndef RECORD_STORAGE
#define RECORD_STORAGE 0
#endif

typedef void Storage;

static inline void* furi_record_open(uint32_t record) {
    static uint8_t storage_handle;
    (void)record;
    return &storage_handle;
}

static inline void furi_record_close(uint32_t record) {
    (void)record;
}

#ifdef KDBX_DEBUG
#define furi_assert(expr) assert(expr)
#else
#define furi_assert(expr) ((void)0)
#endif

#ifndef UNUSED
#define UNUSED(x) ((void)(x))
#endif

#ifndef COUNT_OF
#define COUNT_OF(x) (sizeof(x) / sizeof((x)[0]))
#endif

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif

#ifndef FURI_LOG_T
#define FURI_LOG_T(tag, fmt, ...) \
    do { (void)(tag); (void)(fmt); } while(0)
#endif
#ifndef FURI_LOG_E
#define FURI_LOG_E(tag, fmt, ...) \
    do { (void)(tag); (void)(fmt); } while(0)
#endif

uint32_t furi_get_tick(void);
uint32_t furi_ms_to_ticks(uint32_t ms);
void furi_delay_ms(uint32_t ms);
void furi_thread_yield(void);

static inline size_t memmgr_get_free_heap(void) { return SIZE_MAX; }
static inline size_t memmgr_heap_get_max_free_block(void) { return SIZE_MAX; }

#ifdef __cplusplus
}
#endif
