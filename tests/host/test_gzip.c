#include "kdbx_gzip.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>

static bool collect(const uint8_t* data, size_t size, void* context) {
    uint8_t* out = context;
    memcpy(out, data, size);
    return true;
}

int main(void) {
    const char* text = "KeePassB KDBX 4 gzip round-trip";
    uint8_t compressed[256];
    uint8_t plain[256] = {0};
    z_stream zs;
    KDBXGzipTelemetry telemetry;
    memset(&zs, 0, sizeof(zs));
    assert(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8,
                        Z_DEFAULT_STRATEGY) == Z_OK);
    zs.next_in = (Bytef*)text;
    zs.avail_in = (uInt)strlen(text);
    zs.next_out = compressed;
    zs.avail_out = sizeof(compressed);
    assert(deflate(&zs, Z_FINISH) == Z_STREAM_END);
    const size_t compressed_size = zs.total_out;
    deflateEnd(&zs);

    assert(kdbx_gzip_emit_stream(compressed, compressed_size, sizeof(plain),
                                 collect, plain, &telemetry));
    assert(telemetry.status == KDBXGzipStatusOk);
    assert(strcmp((const char*)plain, text) == 0);

    assert(!kdbx_gzip_emit_stream(compressed, compressed_size, 4,
                                  collect, plain, &telemetry));
    assert(telemetry.status == KDBXGzipStatusOutputTooLarge);
    puts("gzip ok");
    return 0;
}
