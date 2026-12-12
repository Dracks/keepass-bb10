#include "kdbx_gzip.h"

#include <string.h>
#include <zlib.h>

static void kdbx_gzip_set_telemetry(
    KDBXGzipTelemetry* telemetry,
    KDBXGzipStatus status,
    size_t expected_output_size,
    size_t expected_input_size,
    int inflate_status,
    size_t consumed_input_size,
    size_t actual_output_size) {
    if(telemetry == NULL) return;
    memset(telemetry, 0, sizeof(*telemetry));
    telemetry->status = status;
    telemetry->expected_output_size = expected_output_size;
    telemetry->expected_input_size = expected_input_size;
    telemetry->inflate_status = inflate_status;
    telemetry->consumed_input_size = consumed_input_size;
    telemetry->actual_output_size = actual_output_size;
    telemetry->inflate_path = KDBXGzipInflatePathContiguousCallback;
}

static uint32_t kdbx_gzip_read_le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

bool kdbx_gzip_emit_stream(
    const uint8_t* data,
    size_t data_size,
    size_t max_output_size,
    KDBXGzipOutputCallback callback,
    void* context,
    KDBXGzipTelemetry* telemetry) {
    if(data == NULL || callback == NULL) {
        kdbx_gzip_set_telemetry(telemetry, KDBXGzipStatusInvalidArgument, 0, data_size, 0, 0, 0);
        return false;
    }

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int rc = inflateInit2(&zs, 15 + 32);
    if(rc != Z_OK) {
        kdbx_gzip_set_telemetry(
            telemetry,
            rc == Z_MEM_ERROR ? KDBXGzipStatusOutputAllocFailed : KDBXGzipStatusInflateFailed,
            0,
            data_size,
            rc,
            0,
            0);
        return false;
    }

    zs.next_in = (Bytef*)data;
    zs.avail_in = (uInt)data_size;

    uint8_t out[256];
    size_t actual_output_size = 0;
    KDBXGzipStatus status = KDBXGzipStatusInflateFailed;
    bool ok = false;

    for(;;) {
        zs.next_out = out;
        zs.avail_out = sizeof(out);
        rc = inflate(&zs, Z_NO_FLUSH);

        size_t produced = sizeof(out) - (size_t)zs.avail_out;
        if(produced > 0) {
            if(actual_output_size + produced > max_output_size) {
                status = KDBXGzipStatusOutputTooLarge;
                break;
            }
            if(!callback(out, produced, context)) {
                status = KDBXGzipStatusOutputRejected;
                break;
            }
            actual_output_size += produced;
        }

        if(rc == Z_STREAM_END) {
            if(zs.avail_in != 0) {
                status = KDBXGzipStatusInputSizeMismatch;
                break;
            }
            if(data_size >= 8) {
                uint32_t expected_size = kdbx_gzip_read_le32(data + data_size - 4);
                if((uint32_t)actual_output_size != expected_size) {
                    status = KDBXGzipStatusOutputSizeMismatch;
                    break;
                }
                /* zlib already validated the trailer CRC when using gzip wrapper. */
            }
            status = KDBXGzipStatusOk;
            ok = true;
            break;
        }

        if(rc == Z_OK) {
            if(produced == 0 && zs.avail_in == 0) {
                status = KDBXGzipStatusTruncatedInput;
                break;
            }
            continue;
        }

        if(rc == Z_BUF_ERROR) {
            status = KDBXGzipStatusTruncatedInput;
        } else if(rc == Z_MEM_ERROR) {
            status = KDBXGzipStatusOutputAllocFailed;
        } else if(rc == Z_DATA_ERROR) {
            if(zs.msg != NULL && strstr(zs.msg, "incorrect data check") != NULL) {
                status = KDBXGzipStatusCrcMismatch;
            } else if(zs.msg != NULL && strstr(zs.msg, "incorrect length check") != NULL) {
                status = KDBXGzipStatusOutputSizeMismatch;
            } else {
                status = KDBXGzipStatusInflateFailed;
            }
        } else {
            status = KDBXGzipStatusInflateFailed;
        }
        break;
    }

    size_t consumed = data_size - (size_t)zs.avail_in;
    size_t expected_output_size = actual_output_size;
    if(data_size >= 8) {
        expected_output_size = (size_t)kdbx_gzip_read_le32(data + data_size - 4);
    }
    inflateEnd(&zs);
    kdbx_gzip_set_telemetry(
        telemetry,
        status,
        expected_output_size,
        data_size,
        rc,
        consumed,
        actual_output_size);
    return ok;
}
