#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Stream Stream;

typedef enum {
    StreamOffsetFromStart = 0,
    StreamOffsetFromCurrent,
    StreamOffsetFromEnd,
} StreamOffset;

Stream* file_stream_alloc(void* storage);
bool file_stream_open(Stream* stream, const char* path, uint8_t access_mode, uint8_t open_mode);
bool file_stream_close(Stream* stream);
void stream_free(Stream* stream);

size_t stream_read(Stream* stream, uint8_t* data, size_t size);
size_t stream_write(Stream* stream, const uint8_t* data, size_t size);
bool stream_seek(Stream* stream, int32_t offset, StreamOffset offset_type);
size_t stream_tell(Stream* stream);
size_t stream_size(Stream* stream);
size_t stream_read_line(Stream* stream, char* buffer, size_t size);
bool stream_rewind(Stream* stream);
bool stream_delete_and_insert(Stream* stream, size_t delete_size, const uint8_t* data, size_t data_size);
int stream_write_format(Stream* stream, const char* format, ...);
int stream_write_cstring(Stream* stream, const char* string);

#ifdef __cplusplus
}
#endif
