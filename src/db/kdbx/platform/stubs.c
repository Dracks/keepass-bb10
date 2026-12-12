#include <furi.h>
#include <furi_hal_random.h>
#include <storage/storage.h>
#include <toolbox/stream/file_stream.h>

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct Stream {
    FILE* file;
    bool readable;
    bool writable;
};


Stream* file_stream_alloc(void* storage) {
    (void)storage;
    Stream* stream = (Stream*)malloc(sizeof(Stream));
    if(stream == NULL) return NULL;
    memset(stream, 0, sizeof(Stream));
    return stream;
}

bool file_stream_open(Stream* stream, const char* path, uint8_t access_mode, uint8_t open_mode) {
    if(stream == NULL || path == NULL) return false;
    if(stream->file != NULL) {
        fclose(stream->file);
        stream->file = NULL;
    }
    const char* mode = "rb";
    if(open_mode == FSOM_OPEN_APPEND) {
        mode = (access_mode & FSAM_READ) ? "a+b" : "ab";
    } else if(open_mode == FSOM_CREATE_ALWAYS) {
        mode = (access_mode & FSAM_READ) ? "w+b" : "wb";
    } else if((access_mode & FSAM_READ_WRITE) == FSAM_READ_WRITE) {
        mode = "r+b";
    } else if(access_mode & FSAM_WRITE) {
        mode = "r+b";
    } else {
        mode = "rb";
    }
    stream->file = fopen(path, mode);
    stream->readable = (access_mode & FSAM_READ) != 0;
    stream->writable = (access_mode & FSAM_WRITE) != 0 || open_mode == FSOM_OPEN_APPEND;
    if(stream->file == NULL && (access_mode & FSAM_WRITE) && open_mode == FSOM_OPEN_ALWAYS) {
        stream->file = fopen(path, "w+b");
    }
    return stream->file != NULL;
}

bool file_stream_close(Stream* stream) {
    if(stream == NULL || stream->file == NULL) return false;
    int rc = fclose(stream->file);
    stream->file = NULL;
    return rc == 0;
}

void stream_free(Stream* stream) {
    if(stream == NULL) return;
    if(stream->file != NULL) fclose(stream->file);
    free(stream);
}

size_t stream_read(Stream* stream, uint8_t* data, size_t size) {
    if(stream == NULL || stream->file == NULL || data == NULL) return 0;
    if(size == 0) return 0;
    return fread(data, 1, size, stream->file);
}

size_t stream_write(Stream* stream, const uint8_t* data, size_t size) {
    if(stream == NULL || stream->file == NULL || data == NULL) return 0;
    if(size == 0) return 0;
    return fwrite(data, 1, size, stream->file);
}

bool stream_seek(Stream* stream, int32_t offset, StreamOffset offset_type) {
    if(stream == NULL || stream->file == NULL) return false;
    int whence = SEEK_SET;
    if(offset_type == StreamOffsetFromCurrent) whence = SEEK_CUR;
    else if(offset_type == StreamOffsetFromEnd) whence = SEEK_END;
    return fseeko(stream->file, (off_t)offset, whence) == 0;
}

size_t stream_tell(Stream* stream) {
    if(stream == NULL || stream->file == NULL) return 0;
    off_t pos = ftello(stream->file);
    if(pos < 0) return 0;
    return (size_t)pos;
}

size_t stream_size(Stream* stream) {
    if(stream == NULL || stream->file == NULL) return 0;
    int fd = fileno(stream->file);
    struct stat st;
    if(fd < 0 || fstat(fd, &st) != 0) return 0;
    if(st.st_size < 0) return 0;
    return (size_t)st.st_size;
}

size_t stream_read_line(Stream* stream, char* buffer, size_t size) {
    if(stream == NULL || stream->file == NULL || buffer == NULL || size == 0) return 0;
    if(fgets(buffer, (int)size, stream->file) == NULL) return 0;
    return strlen(buffer);
}

bool stream_rewind(Stream* stream) {
    if(stream == NULL || stream->file == NULL) return false;
    rewind(stream->file);
    return true;
}

bool stream_delete_and_insert(Stream* stream, size_t delete_size, const uint8_t* data, size_t data_size) {
    (void)stream;
    (void)delete_size;
    (void)data;
    (void)data_size;
    return false;
}

int stream_write_format(Stream* stream, const char* format, ...) {
    if(stream == NULL || stream->file == NULL || format == NULL) return -1;
    va_list args;
    va_start(args, format);
    int rc = vfprintf(stream->file, format, args);
    va_end(args);
    return rc;
}

int stream_write_cstring(Stream* stream, const char* string) {
    if(stream == NULL || stream->file == NULL || string == NULL) return -1;
    return fputs(string, stream->file);
}

uint32_t furi_get_tick(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint32_t)((uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U);
}

uint32_t furi_ms_to_ticks(uint32_t ms) {
    return ms;
}

void furi_delay_ms(uint32_t ms) {
    usleep((useconds_t)ms * 1000U);
}

void furi_thread_yield(void) {
    sched_yield();
}

void furi_hal_random_fill_buf(uint8_t* buf, size_t len) {
    if(buf == NULL || len == 0) return;
    int fd = open("/dev/urandom", O_RDONLY);
    if(fd < 0) {
        memset(buf, 0, len);
        return;
    }
    size_t off = 0;
    while(off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if(r <= 0) break;
        off += (size_t)r;
    }
    if(off < len) memset(buf + off, 0, len - off);
    close(fd);
}
