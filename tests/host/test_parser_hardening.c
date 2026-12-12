#include "kdbx_parser.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void write_all(int fd, const uint8_t* data, size_t size) {
    assert(write(fd, data, size) == (ssize_t)size);
}

static void test_truncated_header_reports_error(void) {
    char path[] = "/tmp/kdbx-hardening-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const uint8_t prefix[] = {0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5,
                              0x00, 0x00, 0x04, 0x00};
    write_all(fd, prefix, sizeof(prefix));
    close(fd);

    KDBXParser* parser = kdbx_parser_alloc();
    assert(parser != NULL);
    assert(!kdbx_parser_process_file(parser, path));
    assert(strlen(kdbx_parser_get_last_error(parser)) > 0);
    kdbx_parser_free(parser);
    unlink(path);
}

static void test_compression_field_size_is_four(void) {
    char path[] = "/tmp/kdbx-hardening-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const uint8_t bytes[] = {
        0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00,
        0x03, 0x08, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0};
    write_all(fd, bytes, sizeof(bytes));
    close(fd);

    KDBXParser* parser = kdbx_parser_alloc();
    assert(parser != NULL);
    assert(!kdbx_parser_process_file(parser, path));
    assert(strstr(kdbx_parser_get_last_error(parser), "compression") != NULL);
    kdbx_parser_free(parser);
    unlink(path);
}

static void test_kdf_block_size_is_bounded(void) {
    char path[] = "/tmp/kdbx-hardening-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const uint8_t bytes[] = {
        0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00,
        0x0B, 0x01, 0x00, 0x01, 0x00};
    write_all(fd, bytes, sizeof(bytes));
    close(fd);

    KDBXParser* parser = kdbx_parser_alloc();
    assert(parser != NULL);
    assert(!kdbx_parser_process_file(parser, path));
    assert(strlen(kdbx_parser_get_last_error(parser)) > 0);
    kdbx_parser_free(parser);
    unlink(path);
}

int main(void) {
    test_truncated_header_reports_error();
    test_compression_field_size_is_four();
    test_kdf_block_size_is_bounded();
    kdbx_parser_free(NULL);
    puts("hardening ok");
    return 0;
}
