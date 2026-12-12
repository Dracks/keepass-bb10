# KDBX 4 Read-Only Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Open KDBX 4.0/4.1 databases read-only on BB10 by vendoring FlipPass's KDBX engine and mapping its model into KeePassB.

**Architecture:** Vendor the FlipPass `kdbx/` parser, KDF, protected-value, XML, and model code plus the Argon2 reference implementation under `src/db/kdbx`. Add a minimal BB10/POSIX Flipper shim, a zlib gzip adapter, an app-owned inner-header parser and XML-to-`KDBXGroup` loader, and a C++ `Kdbx4Reader` that maps the library tree into `PwGroupV4`/`PwEntryV4`. `PwDatabaseV4::load()` branches on the version word: major 3 keeps the existing path unchanged; major 4 uses the new adapter and marks the database read-only.

**Tech Stack:** C99 (vendored library and shim), Qt4/C++98 with `-frtti` (app adapter), zlib, CMake + BB10 toolchain, host C test harness compiled with the system compiler.

**Spec:** `docs/superpowers/specs/2026-12-03-kdbx4-read-support-design.md`

## Global Constraints

- Target is BlackBerry OS 10, `bb10-arm`, via `XIAZY/blackberry10-toolchain`.
- App C++ is compiled with `-std=gnu++98 -fno-exceptions -fno-rtti`; the database layer adds `-frtti`. New C++ must fit that dialect.
- Vendored C is compiled as C99 (`-std=gnu99`). Define `ARGON2_NO_THREADS` for all Argon2 sources.
- Vendor FlipPass at commit `773d61e6a6be1e27724418bf0906e8a6aadb0793` and Argon2 at `f57e61e19229e23c4445b85494dbf7c07de721cb`.
- Vendored FlipPass code is GPL-3.0; Argon2 is CC0-1.0/Apache-2.0. Ship both licences and the provenance README.
- KDBX 4 is read-only in this milestone. No KDBX 4 writer, master-key change, history, attachments, tags, custom icons, colours, auto-type associations, group notes, timestamps, or Meta.
- KDBX 3.1 behaviour must not change.
- Never log passwords, keys, protected values, or decrypted XML. `FLIPPASS_ENABLE_LOGS` is `0`.
- Output/stream limit: `KDBX_MAX_STREAM_OUTPUT_SIZE = 64 * 1024 * 1024` bytes; payload and block limits use the same value.
- Argon2 memory cap: 512 MiB (`524288` KiB) before calling `argon2_hash()`.
- XML depth limit: 64. Per-value text limit: 1 MiB.
- Fixture password is `testpass`. Fixture contents: group `Root` with child `Internet`; entry `Example` / `alice` / `s3cret!` / `https://example.com` / `hello notes`.
- BB10 compile-only command:
  `podman run --rm -e HOME=/tmp/bb10-home -v "$PWD":/src:z ghcr.io/xiazy/blackberry10-toolchain:latest bb10-build --compile-only /src`
- Full BB10 build command:
  `podman run --rm -e HOME=/tmp/bb10-home -v "$PWD":/src:z ghcr.io/xiazy/blackberry10-toolchain:latest bb10-build /src`

## Review Focus

1. **Protected values inside `<History>`**: a later protected value must decode correctly even after a history section is skipped. Pinned by `test_model_loader.c` in Task 6.
2. **Oversized or truncated header field lengths**: compression, KDF, and unknown fields must fail with a clear error before allocating or seeking huge distances. Pinned by `test_parser_hardening.c` in Task 2.
3. **Wrong password on a KDBX 4 file**: must surface as `invalidPasswordOrKey()`, not a generic parse error. Pinned by the header-HMAC test in Task 4 and the wrong-password fixture test in Task 7.
4. **Unknown inner-header stream id or malformed inner header**: must be a hard error, never a silent drop of protected values. Pinned by `test_inner_header.c` in Task 5.
5. **KDBX 3.1 regression**: opening, editing, and saving `assets/demo.kdbx` must still work because the major-3 branch is untouched. Pinned by the manual checklist in Task 10.

---

## File Structure

```text
src/db/kdbx/
├── README.md                     provenance, pinned commits, local patches, licences
├── flippass_build_config.h       feature switches and limits
├── LICENSE-FlipPass-GPL-3.0.txt
├── LICENSE-Argon2.txt
├── kdbx/                         vendored FlipPass read-path subset
├── argon2/                       vendored Argon2 reference implementation
├── platform/
│   ├── include/                  minimal Flipper API headers
│   ├── stubs.c                   POSIX storage/stream/record/tick/random shim
│   └── kdbx_gzip_zlib.c          kdbx_gzip_emit_stream() on zlib
├── kdbx_inner_header.{h,c}       KDBX 4 inner-header parse + protected-stream init
├── kdbx_model_loader.{h,c}       XML -> KDBXGroup/KDBXEntry tree
└── Kdbx4Reader.{h,cpp}           C++ orchestration and PwGroupV4/PwEntryV4 mapping

src/db/v4/ProgressBoundsV4.{h,cpp}  shared progress bounds for V3/V4 adapters
tests/host/                          committed host C tests and Makefile
tests/data/                          committed KDBX 4 fixtures and README
```

Each file has one responsibility: the vendored engine knows the format, the shim knows POSIX/BB10, the local C loader knows the XML-to-model subset, and the C++ adapter knows KeePassB's Qt model.

---

### Task 1: Vendor the library, add the BB10 shim, gzip adapter, and build plumbing

**Files:**
- Create: `src/db/kdbx/README.md`
- Create: `src/db/kdbx/LICENSE-FlipPass-GPL-3.0.txt`
- Create: `src/db/kdbx/LICENSE-Argon2.txt`
- Create: `src/db/kdbx/flippass_build_config.h`
- Create: `src/db/kdbx/kdbx/` (vendored FlipPass files listed below)
- Create: `src/db/kdbx/argon2/` (vendored Argon2 files listed below)
- Create: `src/db/kdbx/platform/include/furi.h`
- Create: `src/db/kdbx/platform/include/furi_hal.h`
- Create: `src/db/kdbx/platform/include/furi_hal_random.h`
- Create: `src/db/kdbx/platform/include/gui/gui.h`
- Create: `src/db/kdbx/platform/include/gui/view_dispatcher.h`
- Create: `src/db/kdbx/platform/include/storage/storage.h`
- Create: `src/db/kdbx/platform/include/toolbox/stream/stream.h`
- Create: `src/db/kdbx/platform/include/toolbox/stream/file_stream.h`
- Create: `src/db/kdbx/platform/stubs.c`
- Create: `src/db/kdbx/platform/kdbx_gzip_zlib.c`
- Create: `tests/host/Makefile`
- Create: `tests/host/test_smoke.c`
- Create: `tests/host/test_gzip.c`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Consumes: nothing.
- Produces: the vendored library compiled on host and BB10; `KDBXParser* kdbx_parser_alloc(void)` and `void kdbx_parser_free(KDBXParser*)`; `bool kdbx_gzip_emit_stream(const uint8_t*, size_t, size_t, KDBXGzipOutputCallback, void*, KDBXGzipTelemetry*)`.

- [ ] **Step 1: Write the failing host smoke and gzip tests**

`tests/host/test_smoke.c`:

```c
#include "kdbx_parser.h"
#include <stdio.h>

int main(void) {
    KDBXParser* parser = kdbx_parser_alloc();
    if(parser == NULL) {
        fprintf(stderr, "kdbx_parser_alloc returned NULL\n");
        return 1;
    }
    kdbx_parser_free(parser);
    puts("smoke ok");
    return 0;
}
```

`tests/host/test_gzip.c`:

```c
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
```

- [ ] **Step 2: Run the host tests to verify they fail**

Run: `make -C tests/host test`
Expected: FAIL because vendored sources and headers do not exist.

- [ ] **Step 3: Vendor FlipPass and Argon2 at the pinned commits**

Clone if the research trees are absent:

```bash
git clone https://github.com/Arckanos/FlipPass.git /tmp/opencode/flippass
git -C /tmp/opencode/flippass checkout 773d61e6a6be1e27724418bf0906e8a6aadb0793
git clone https://github.com/P-H-C/phc-winner-argon2.git /tmp/opencode/argon2
git -C /tmp/opencode/argon2 checkout f57e61e19229e23c4445b85494dbf7c07de721cb
```

Copy the read-path subset:

```bash
mkdir -p src/db/kdbx/kdbx src/db/kdbx/argon2/include src/db/kdbx/argon2/src/blake2
cp /tmp/opencode/flippass/kdbx/{aes.h,aescrypt.c,aeskey.c,aes_modes.c,aesopt.h,aestab.c,aestab.h} src/db/kdbx/kdbx/
cp /tmp/opencode/flippass/kdbx/{brg_endian.h,byte_order.h,hmac.c,hmac.h,memzero.c,memzero.h,sha2.c,sha2.h} src/db/kdbx/kdbx/
cp /tmp/opencode/flippass/kdbx/{kdbx_arena.c,kdbx_arena.h,kdbx_constants.h,kdbx_data.c,kdbx_data.h} src/db/kdbx/kdbx/
cp /tmp/opencode/flippass/kdbx/{kdbx_gzip.h,kdbx_hash.h,kdbx_includes.h,kdbx_kdf_params.c,kdbx_kdf_params.h} src/db/kdbx/kdbx/
cp /tmp/opencode/flippass/kdbx/{kdbx_parser.c,kdbx_parser.h,kdbx_protected.c,kdbx_protected.h,kdbx_vault.h,xml_parser.c,xml_parser.h} src/db/kdbx/kdbx/
cp /tmp/opencode/flippass/LICENSE src/db/kdbx/LICENSE-FlipPass-GPL-3.0.txt
cp /tmp/opencode/argon2/include/argon2.h src/db/kdbx/argon2/include/
cp /tmp/opencode/argon2/src/{argon2.c,core.c,core.h,encoding.c,encoding.h,ref.c,thread.h} src/db/kdbx/argon2/src/
cp /tmp/opencode/argon2/src/blake2/{blake2b.c,blake2.h,blake2-impl.h,blamka-round-ref.h} src/db/kdbx/argon2/src/blake2/
cp /tmp/opencode/argon2/LICENSE src/db/kdbx/LICENSE-Argon2.txt
```

Do not vendor `kdbx_vault.c`, `kdbx_open_*`, `kdbx_header_scan.*`, or the miniz files.

- [ ] **Step 4: Add `flippass_build_config.h` and the platform shim**

`src/db/kdbx/flippass_build_config.h`:

```c
#pragma once

#ifndef FLIPPASS_ENABLE_LOGS
#define FLIPPASS_ENABLE_LOGS 0
#endif
#ifndef FLIPPASS_ENABLE_PARSER_FURI_TRACE
#define FLIPPASS_ENABLE_PARSER_FURI_TRACE 0
#endif
#ifndef FLIPPASS_ENABLE_VERBOSE_UNLOCK_LOG
#define FLIPPASS_ENABLE_VERBOSE_UNLOCK_LOG 0
#endif

#ifndef KDBX_MAX_STREAM_OUTPUT_SIZE
#define KDBX_MAX_STREAM_OUTPUT_SIZE (64U * 1024U * 1024U)
#endif
#ifndef KDBX_MAX_PAYLOAD_SIZE
#define KDBX_MAX_PAYLOAD_SIZE KDBX_MAX_STREAM_OUTPUT_SIZE
#endif
#ifndef KDBX_MAX_BLOCK_SIZE
#define KDBX_MAX_BLOCK_SIZE KDBX_MAX_PAYLOAD_SIZE
#endif
#ifndef KDBX_MAX_HEADER_FIELD_SIZE
#define KDBX_MAX_HEADER_FIELD_SIZE (1024U * 1024U)
#endif
#ifndef KDBX_MAX_KDF_PARAMETERS_SIZE
#define KDBX_MAX_KDF_PARAMETERS_SIZE (64U * 1024U)
#endif
```

`furi.h` provides `furi_assert`, `FURI_LOG_T`, `FURI_LOG_E`, `UNUSED`, `EXT_PATH`, `RECORD_STORAGE`, the `Storage`/`File` forward declarations, `furi_record_open/close`, tick/sleep/yield helpers, `memmgr_*`, and `furi_hal_random_fill_buf`. `furi_assert` is `assert()` when `KDBX_DEBUG` is defined and a no-op otherwise. `FURI_LOG_T`/`FURI_LOG_E` are no-ops. `memmgr_*` return `0`.

`storage/storage.h` defines `FSAM_READ`, `FSAM_WRITE`, `FSAM_APPEND`, `FSOM_OPEN_EXISTING`, `FSOM_OPEN_APPEND`, `FSOM_CREATE_ALWAYS`, and `struct Storage`. `toolbox/stream/stream.h` defines the opaque `Stream`, `StreamOffset` (`FromStart`, `FromCurrent`, `FromEnd`), and prototypes for read/write/seek/tell/size/write helpers. `file_stream.h` declares `file_stream_alloc/open/close`.

`stubs.c` implements the stream over `FILE*` using `fopen`, `fread`, `fwrite`, `fseeko`, `ftello`, and `fstat(fileno(fp))` for 64-bit sizes. `file_stream_open` maps `FSAM_READ` to `"rb"`, `FSAM_WRITE` to `"wb"`, `FSAM_APPEND` to `"ab"`; `FSOM_OPEN_APPEND` forces append. `furi_record_open` returns a static `Storage`. `furi_get_tick`/`furi_ms_to_ticks` use `clock_gettime(CLOCK_MONOTONIC)`; `furi_delay_ms` uses `usleep`; `furi_thread_yield` uses `sched_yield`; `furi_hal_random_fill_buf` reads `/dev/urandom`.

- [ ] **Step 5: Implement the zlib gzip adapter**

`kdbx_gzip_zlib.c` implements only `kdbx_gzip_emit_stream`:

- `inflateInit2(&zs, 15 + 32)`.
- Feed `data` and emit produced bytes through `callback`.
- Before each emission, reject if `actual_output_size + produced > max_output_size` with `KDBXGzipStatusOutputTooLarge`.
- Return `KDBXGzipStatusOutputRejected` if `callback` returns false.
- Map `Z_MEM_ERROR` to `KDBXGzipStatusOutputAllocFailed`, `Z_DATA_ERROR` with a CRC/size message to `KDBXGzipStatusCrcMismatch` or `KDBXGzipStatusOutputSizeMismatch`, other `Z_DATA_ERROR` to `KDBXGzipStatusInflateFailed`, and `Z_BUF_ERROR`/`Z_OK` without `Z_STREAM_END` to `KDBXGzipStatusTruncatedInput`.
- Set `telemetry->status`, `actual_output_size`, `consumed_input_size`, `expected_input_size`, and `inflate_status`.
- Reject trailing input after `Z_STREAM_END` with `KDBXGzipStatusInputSizeMismatch`.

- [ ] **Step 6: Add the host Makefile and CMake plumbing**

`tests/host/Makefile`:

```make
VENDOR := ../../src/db/kdbx
CC := cc
CFLAGS := -std=gnu99 -O2 -Wall -Wextra -DARGON2_NO_THREADS \
  -I$(VENDOR) -I$(VENDOR)/kdbx -I$(VENDOR)/platform/include \
  -I$(VENDOR)/argon2/include -I$(VENDOR)/argon2/src
LDLIBS := -lz

VENDOR_C := $(VENDOR)/kdbx/aescrypt.c $(VENDOR)/kdbx/aeskey.c \
  $(VENDOR)/kdbx/aes_modes.c $(VENDOR)/kdbx/aestab.c \
  $(VENDOR)/kdbx/hmac.c $(VENDOR)/kdbx/memzero.c $(VENDOR)/kdbx/sha2.c \
  $(VENDOR)/kdbx/kdbx_arena.c $(VENDOR)/kdbx/kdbx_data.c \
  $(VENDOR)/kdbx/kdbx_kdf_params.c $(VENDOR)/kdbx/kdbx_parser.c \
  $(VENDOR)/kdbx/kdbx_protected.c $(VENDOR)/kdbx/xml_parser.c \
  $(VENDOR)/argon2/src/argon2.c $(VENDOR)/argon2/src/core.c \
  $(VENDOR)/argon2/src/encoding.c $(VENDOR)/argon2/src/ref.c \
  $(VENDOR)/argon2/src/blake2/blake2b.c \
  $(VENDOR)/platform/stubs.c $(VENDOR)/platform/kdbx_gzip_zlib.c

TESTS := test_smoke test_gzip

all: $(TESTS)

test_smoke: test_smoke.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_gzip: test_gzip.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test: $(TESTS)
	./test_smoke
	./test_gzip

clean:
	rm -f $(TESTS)

.PHONY: all test clean
```

`CMakeLists.txt` changes:

- `project(KeePassB LANGUAGES C CXX)`.
- Add a `KDBX_C_SOURCES` list with every vendored C source used by the Makefile plus the shim/gzip adapter.
- Add `KDBX_C_SOURCES` to `add_executable(KeePassB ...)`.
- Add include dirs: `${CMAKE_CURRENT_SOURCE_DIR}/src/db/kdbx`, `.../src/db/kdbx/kdbx`, `.../src/db/kdbx/platform/include`, `.../src/db/kdbx/argon2/include`, `.../src/db/kdbx/argon2/src`.
- `target_compile_definitions(KeePassB PRIVATE ARGON2_NO_THREADS)`.
- `target_compile_options(KeePassB PRIVATE $<$<COMPILE_LANGUAGE:C>:-std=gnu99>)`.

- [ ] **Step 7: Run the host tests to verify they pass**

Run: `make -C tests/host test`
Expected: `smoke ok` and `gzip ok`.

- [ ] **Step 8: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0 and `build/cmake/arm/o.le-v7-g/KeePassB` exists.

- [ ] **Step 9: Commit**

```bash
git add src/db/kdbx tests/host CMakeLists.txt
git commit -m "build: vendor KDBX 4 read path and BB10 platform shim"
```

---

### Task 2: Harden parser allocation, header errors, and header field sizes

**Files:**
- Modify: `src/db/kdbx/kdbx/kdbx_parser.c`
- Modify: `src/db/kdbx/flippass_build_config.h`
- Create: `tests/host/test_parser_hardening.c`
- Modify: `tests/host/Makefile`

**Interfaces:**
- Consumes: Task 1 vendored parser and shim.
- Produces: `kdbx_parser_alloc()` returns `NULL` on allocation failure; `kdbx_parser_free(NULL)` is safe; `kdbx_parser_process_file()` leaves a non-empty `kdbx_parser_get_last_error()` after header failures; compression and KDF field sizes are bounded.

- [ ] **Step 1: Write the failing hardening tests**

`tests/host/test_parser_hardening.c` writes malformed files with `mkstemp`, calls `kdbx_parser_process_file`, and asserts failure plus a non-empty error:

```c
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
        0x03, 0x08, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0
    };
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
        0x0B, 0x01, 0x00, 0x01, 0x00
    };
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
```

Add `test_parser_hardening` to `TESTS` and the `test` recipe in the Makefile.

- [ ] **Step 2: Run the test to verify it fails**

Run: `make -C tests/host test_parser_hardening && ./tests/host/test_parser_hardening`
Expected: FAIL because header errors are cleared or not set and compression size is unchecked.

- [ ] **Step 3: Implement the parser hardening**

In `kdbx_parser.c`:

- Replace the unconditional limit defines with `#ifndef` guards so `flippass_build_config.h` controls them (the config is already included through `kdbx_parser.h`):
  `KDBX_MAX_PAYLOAD_SIZE`, `KDBX_MAX_BLOCK_SIZE`, `KDBX_MAX_STREAM_OUTPUT_SIZE`, plus new `KDBX_MAX_HEADER_FIELD_SIZE` and `KDBX_MAX_KDF_PARAMETERS_SIZE`.
- In `kdbx_parser_alloc()`, allocate with `malloc(sizeof(*parser))`, `memset` it to zero, check `furi_record_open` and `file_stream_alloc` for `NULL`, and clean up on failure.
- In `kdbx_parser_free()`, return immediately when `parser == NULL`.
- In `kdbx_parser_read_header()`, call `kdbx_parser_set_error()` on every failure path. At minimum:
  - signature read/mismatch: `"Unable to read the KDBX signature."`
  - version read/unsupported: `"Unsupported KDBX version."`
  - field ID/size read: `"The database header is truncated."`
  - end marker size not 4: `"The end-of-header marker is invalid."`
  - unknown field seek failure: `"The database header is truncated."`
- Before the field switch, reject `field_size > KDBX_MAX_HEADER_FIELD_SIZE` with `"A database header field is too large."`.
- For `KDBX_HEADER_FIELD_ID_COMPRESSION_ALGORITHM`, require `field_size == 4`; otherwise set `"The compression field has an invalid size."` and fail.
- For `KDBX_HEADER_FIELD_ID_KDF_PARAMETERS`, reject `field_size == 0` or `field_size > KDBX_MAX_KDF_PARAMETERS_SIZE` with `"The KDF parameter block is too large or empty."` before `malloc`.
- In `kdbx_parser_process_file()`, preserve the header error across `kdbx_parser_reset()`:

```c
if(!kdbx_parser_read_header(parser)) {
    char saved_error[sizeof(parser->last_error)];
    memcpy(saved_error, parser->last_error, sizeof(saved_error));
    kdbx_parser_reset(parser);
    if(saved_error[0] != '\0') {
        memcpy(parser->last_error, saved_error, sizeof(saved_error));
    } else {
        kdbx_parser_set_error(parser, "Unable to read the database header.");
    }
    return false;
}
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `make -C tests/host test_parser_hardening && ./tests/host/test_parser_hardening`
Expected: `hardening ok`.

- [ ] **Step 5: Re-run the full host tests**

Run: `make -C tests/host test`
Expected: `smoke ok`, `gzip ok`, `hardening ok`.

- [ ] **Step 6: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 7: Commit**

```bash
git add src/db/kdbx/kdbx/kdbx_parser.c src/db/kdbx/flippass_build_config.h tests/host/test_parser_hardening.c tests/host/Makefile
git commit -m "fix: harden KDBX parser allocation and header validation"
```

---

### Task 3: Add Argon2 KDF parsing and composite-key derivation

**Files:**
- Modify: `src/db/kdbx/kdbx/kdbx_kdf_params.h`
- Modify: `src/db/kdbx/kdbx/kdbx_kdf_params.c`
- Modify: `src/db/kdbx/kdbx/kdbx_parser.h`
- Modify: `src/db/kdbx/kdbx/kdbx_parser.c`
- Modify: `src/db/kdbx/flippass_build_config.h`
- Create: `tests/host/test_kdf_params.c`
- Modify: `tests/host/Makefile`

**Interfaces:**
- Consumes: Task 1/2 parser, Argon2 sources, vendored SHA-256/AES.
- Produces:
  ```c
  typedef enum {
      KDBXKdfTypeUnknown = 0,
      KDBXKdfTypeAes,
      KDBXKdfTypeArgon2d,
      KDBXKdfTypeArgon2id,
  } KDBXKdfType;

  typedef struct {
      KDBXKdfType type;
      const uint8_t* salt;
      size_t salt_size;
      uint64_t rounds;
      uint64_t memory_bytes;
      uint32_t iterations;
      uint32_t parallelism;
      uint32_t argon2_version;
      uint16_t version; /* VariantDictionary version */
  } KDBXKdfParameters;

  typedef enum {
      /* existing values ... */
      KDBXKdfParseInvalidArgon2Parameters,
  } KDBXKdfParseResult;

  bool kdbx_parser_derive_key_from_composite(
      const KDBXParser* parser,
      const uint8_t* composite_key,
      size_t composite_key_size,
      uint8_t* cipher_key,
      size_t cipher_key_size,
      uint8_t* hmac_key,
      size_t hmac_key_size);
  ```

- [ ] **Step 1: Write the failing KDF parsing test**

`tests/host/test_kdf_params.c` builds a VariantDictionary in memory. Include helpers:

```c
static size_t put_u16(uint8_t* p, uint16_t v) { p[0] = v & 0xFF; p[1] = v >> 8; return 2; }
static size_t put_u32(uint8_t* p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; return 4; }
static size_t put_u64(uint8_t* p, uint64_t v) { put_u32(p, (uint32_t)v); put_u32(p + 4, (uint32_t)(v >> 32)); return 8; }
static size_t put_entry(uint8_t* p, uint8_t type, const char* name,
                        const uint8_t* value, uint32_t value_size) {
    p[0] = type;
    size_t n = 1 + put_u32(p + 1, (uint32_t)strlen(name));
    memcpy(p + n, name, strlen(name)); n += strlen(name);
    n += put_u32(p + n, value_size);
    memcpy(p + n, value, value_size); n += value_size;
    return n;
}
```

Test cases:

```c
static void test_argon2id_parses(void) {
    static const uint8_t uuid_id[16] = {0x9E,0x29,0x8B,0x19,0x56,0xDB,0x47,0x73,
                                        0xB2,0x3D,0xFC,0x3E,0xC6,0xF0,0xA1,0xE6};
    uint8_t salt[32] = {1};
    uint8_t block[512];
    size_t n = put_u16(block, 0x0100);
    n += put_entry(block + n, 0x42, "$UUID", uuid_id, 16);
    n += put_entry(block + n, 0x42, "S", salt, 32);
    uint8_t tmp[8];
    put_u64(tmp, 64ULL * 1024ULL * 1024ULL);
    n += put_entry(block + n, 0x05, "M", tmp, 8);
    put_u64(tmp, 2); n += put_entry(block + n, 0x05, "I", tmp, 8);
    put_u32(tmp, 2); n += put_entry(block + n, 0x04, "P", tmp, 4);
    put_u32(tmp, 0x13); n += put_entry(block + n, 0x04, "V", tmp, 4);
    block[n++] = 0;

    KDBXKdfParameters out;
    assert(kdbx_kdf_parameters_parse(block, n, &out) == KDBXKdfParseOk);
    assert(out.type == KDBXKdfTypeArgon2id);
    assert(out.memory_bytes == 64ULL * 1024ULL * 1024ULL);
    assert(out.iterations == 2);
    assert(out.parallelism == 2);
    assert(out.argon2_version == 0x13);
    assert(out.salt_size == 32);
}
```

Add test cases for: `M` not a multiple of 1024, `I == 0`, `P == 0`, `V == 0x12`, and missing `S`. Each expects `KDBXKdfParseInvalidArgon2Parameters` except missing salt, which expects `KDBXKdfParseMissingSalt`.

- [ ] **Step 2: Run the test to verify it fails**

Run: `make -C tests/host test_kdf_params`
Expected: FAIL to compile because `KDBXKdfTypeArgon2id` and the new fields do not exist.

- [ ] **Step 3: Extend `kdbx_kdf_params.{h,c}`**

- Add `KDBXKdfTypeArgon2d` and `KDBXKdfTypeArgon2id`; remove the old `KDBXKdfTypeArgon2` name or keep it as an alias if it reduces churn.
- Add `memory_bytes`, `iterations`, `parallelism`, and `argon2_version` to `KDBXKdfParameters`.
- Add `KDBXKdfParseInvalidArgon2Parameters`.
- Parse `M`, `I`, `P`, `V` with `kdbx_kdf_read_uint` (accept uint32 or uint64 as KDBX does).
- Map the Argon2 UUIDs to the two types.
- For Argon2, after the dictionary walk validate:
  - salt is present and `salt_size > 0`;
  - `memory_bytes > 0` and `memory_bytes % 1024 == 0`;
  - `memory_bytes / 1024 >= 8ULL * parallelism`;
  - `iterations > 0`;
  - `parallelism > 0`;
  - `argon2_version == 0x10 || argon2_version == 0x13`.
- Return `KDBXKdfParseOk` for valid Argon2 instead of `KDBXKdfParseArgon2`. Keep `KDBXKdfParseArgon2` in the enum only if another caller still references it; otherwise remove it and update messages.
- Add the message `"The Argon2 KDF parameters are incomplete or invalid."` for the new result.

- [ ] **Step 4: Extend `kdbx_parser.{h,c}`**

- Add `KDBXParserKdfTypeArgon2d` and `KDBXParserKdfTypeArgon2id` to the private parser enum.
- Add `memory_bytes`, `iterations`, `parallelism`, and `argon2_version` to the private `KDBXParserKdfParameters`.
- Map `KDBXKdfParameters` to the parser struct in `kdbx_parser_parse_kdf_parameters`.
- Add the Argon2 cap to `flippass_build_config.h`:
  ```c
  #ifndef KDBX_ARGON2_MAX_MEMORY_KIB
  #define KDBX_ARGON2_MAX_MEMORY_KIB 524288U
  #endif
  ```
- Add `kdbx_parser_derive_transformed_key_argon2()` that:
  - rejects `memory_bytes / 1024 > KDBX_ARGON2_MAX_MEMORY_KIB` with `"This database needs more memory than this device can provide."`;
  - calls `kdbx_parser_set_error()` with the Argon2 error string from `argon2_error_message()` on failure;
  - calls the KDF progress callback with `(0, 1)` before and `(1, 1)` after `argon2_hash()`.
- Dispatch `Argon2_d` or `Argon2_id` with `params->argon2_version`.
- Refactor the AES path into a helper that takes a 32-byte composite key instead of a password string. The existing password path must hash `SHA256(SHA256(password))` into that composite and call the helper, preserving current behaviour.
- Implement `kdbx_parser_derive_key_from_composite()`:
  1. validate `composite_key_size == 32`, `cipher_key_size == 32`, `hmac_key_size == 64`;
  2. parse KDF parameters;
  3. run the selected KDF over the passed composite into `transformed_key[32]`;
  4. call `kdbx_parser_derive_key_from_transformed()`;
  5. zero all temporary buffers on every path.
- Declare the new function in `kdbx_parser.h`.

- [ ] **Step 5: Run the KDF test to verify it passes**

Run: `make -C tests/host test_kdf_params && ./tests/host/test_kdf_params`
Expected: `kdf params ok`.

- [ ] **Step 6: Re-run the full host tests**

Run: `make -C tests/host test`
Expected: all existing tests pass.

- [ ] **Step 7: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/db/kdbx/kdbx/kdbx_kdf_params.h src/db/kdbx/kdbx/kdbx_kdf_params.c \
  src/db/kdbx/kdbx/kdbx_parser.h src/db/kdbx/kdbx/kdbx_parser.c \
  src/db/kdbx/flippass_build_config.h tests/host/test_kdf_params.c tests/host/Makefile
git commit -m "feat: support Argon2 KDF and composite-key derivation"
```

---

### Task 4: Verify the KDBX 4 header hash and HMAC

**Files:**
- Modify: `src/db/kdbx/kdbx/kdbx_parser.h`
- Modify: `src/db/kdbx/kdbx/kdbx_parser.c`
- Create: `tests/host/test_header_verify.c`
- Modify: `tests/host/Makefile`

**Interfaces:**
- Consumes: Task 3 KDF/composite APIs, vendored `sha2.c`/`hmac.c`.
- Produces:
  ```c
  typedef enum {
      KDBXHeaderVerifyOk = 0,
      KDBXHeaderVerifyHashMismatch,
      KDBXHeaderVerifyHmacMismatch,
      KDBXHeaderVerifyIoError,
      KDBXHeaderVerifyInvalidArgument,
  } KDBXHeaderVerifyResult;

  KDBXHeaderVerifyResult kdbx_parser_verify_header(
      KDBXParser* parser,
      const uint8_t* hmac_key,
      size_t hmac_key_size);
  ```

- [ ] **Step 1: Write the failing header-verification and composite-key test**

`tests/host/test_header_verify.c` builds a synthetic KDBX 4 header with AES-KDF and known fields:

```c
static void build_header(uint8_t* out, size_t* out_size, uint8_t master_seed[32],
                         uint8_t iv[16], uint8_t salt[32], uint8_t* stored_hash,
                         uint8_t* stored_hmac, const uint8_t hmac_key[64]) { ... }
```

The builder writes: signature, version `0x00040000`, cipher UUID AES256, compression `0`, master seed, IV, an AES-KDF VariantDictionary (`$UUID`, `R=1`, `S`), end marker, header SHA-256, then the header HMAC computed as `HMAC-SHA256(SHA512(0xFF * 8 || hmac_key), header_bytes)`.

Test assertions:

```c
static void test_header_verifies(void) {
    uint8_t file[1024]; size_t file_size;
    uint8_t master_seed[32], iv[16], salt[32], hmac_key[64], hash[32], hmac[32];
    build_header(file, &file_size, master_seed, iv, salt, hash, hmac, hmac_key);
    char path[] = "/tmp/kdbx-header-XXXXXX";
    int fd = mkstemp(path);
    write_all(fd, file, file_size); close(fd);

    KDBXParser* parser = kdbx_parser_alloc();
    assert(kdbx_parser_process_file(parser, path));
    assert(kdbx_parser_verify_header(parser, hmac_key, 64) == KDBXHeaderVerifyOk);
    kdbx_parser_free(parser); unlink(path);
}

static void test_header_hash_mismatch(void) { /* flip a master-seed byte, expect HashMismatch */ }
static void test_header_hmac_mismatch(void) { /* recompute hash, flip stored HMAC, expect HmacMismatch */ }
```

Also assert that `kdbx_parser_derive_key_from_composite()` returns the same keys as a reference calculation performed in the test with `aes_encrypt_key256`, `sha256_Raw`, and `sha512_Raw`.

- [ ] **Step 2: Run the test to verify it fails**

Run: `make -C tests/host test_header_verify`
Expected: FAIL to compile because `kdbx_parser_verify_header` does not exist.

- [ ] **Step 3: Implement `kdbx_parser_verify_header()`**

In `kdbx_parser.c`:

- Capture `const size_t header_size = stream_tell(parser->stream);` (the stream is positioned at the end of the header fields).
- Reject `header_size == 0` or `hmac_key_size != 64` with `KDBXHeaderVerifyInvalidArgument`.
- `stream_seek(parser->stream, 0, StreamOffsetFromStart)`.
- Read the header in 256-byte chunks, feeding `SHA256_CTX`; after the header, read the stored 32-byte hash and `memcmp`.
- Compute `header_hmac_key = SHA512(0xFF * 8 || hmac_key)` using a 72-byte input buffer.
- Seek back to the start, read the header in chunks, feed `HMAC_SHA256_CTX`; after the header, read the stored 32-byte HMAC and `memcmp`.
- Seek back to `header_size` before returning, on every path.
- Zero the header HMAC key and any temporary buffers.
- Return `KDBXHeaderVerifyIoError` if any read/seek fails.
- Declare the function and enum in `kdbx_parser.h`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `make -C tests/host test_header_verify && ./tests/host/test_header_verify`
Expected: `header verify ok`.

- [ ] **Step 5: Re-run the full host tests**

Run: `make -C tests/host test`
Expected: all tests pass.

- [ ] **Step 6: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 7: Commit**

```bash
git add src/db/kdbx/kdbx/kdbx_parser.h src/db/kdbx/kdbx/kdbx_parser.c tests/host/test_header_verify.c tests/host/Makefile
git commit -m "feat: verify KDBX 4 header hash and HMAC"
```

---

### Task 5: Parse the KDBX 4 inner header and initialize the protected stream

**Files:**
- Create: `src/db/kdbx/kdbx_inner_header.h`
- Create: `src/db/kdbx/kdbx_inner_header.c`
- Create: `tests/host/test_inner_header.c`
- Modify: `tests/host/Makefile`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Consumes: Task 1 protected-stream API.
- Produces:
  ```c
  #define KDBX_INNER_HEADER_KEY_MAX 64U

  typedef struct {
      uint32_t stream_id;
      uint8_t key[KDBX_INNER_HEADER_KEY_MAX];
      size_t key_size;
  } KDBXInnerHeader;

  bool kdbx_inner_header_parse(
      const uint8_t* payload,
      size_t payload_size,
      size_t* xml_offset,
      KDBXInnerHeader* out,
      char* error,
      size_t error_size);

  bool kdbx_inner_header_init_protected_stream(
      const KDBXInnerHeader* header,
      KDBXProtectedStream* stream,
      char* error,
      size_t error_size);
  ```

- [ ] **Step 1: Write the failing inner-header test**

Build a payload with:

- type 1, length 4, value `3` (ChaCha20);
- type 2, length 32, key bytes `0x01..0x20`;
- type 3, length 3, binary bytes;
- type 0, length 0;
- XML bytes `"<KeePassFile/>"`.

Assertions:

```c
KDBXInnerHeader header;
size_t xml_offset = 0;
char error[160];
assert(kdbx_inner_header_parse(payload, payload_size, &xml_offset, &header,
                               error, sizeof(error)));
assert(header.stream_id == 3);
assert(header.key_size == 32);
assert(xml_offset == payload_size - strlen("<KeePassFile/>"));
assert(strcmp((const char*)payload + xml_offset, "<KeePassFile/>") == 0);

KDBXProtectedStream stream;
assert(kdbx_inner_header_init_protected_stream(&header, &stream, error, sizeof(error)));
```

To test decoding: create a second stream from the same key, apply it to the plaintext `"secret"`, base64-encode the result, then decode it with the first stream via `kdbx_protected_value_decode()` and assert `"secret"`.

Add failure tests: truncated item, unknown stream id `1` or `4`, and a type-2 key longer than 64 bytes. Each must return false and set a non-empty error.

- [ ] **Step 2: Run the test to verify it fails**

Run: `make -C tests/host test_inner_header`
Expected: FAIL because `kdbx_inner_header.h` does not exist.

- [ ] **Step 3: Implement the inner-header parser**

In `kdbx_inner_header.c`:

- Set `*xml_offset = 0`, zero `out`, and clear `error` at entry.
- Walk `pos` from `0`: read one type byte and a 4-byte little-endian length. Reject a length that exceeds the remaining payload with `"The KDBX 4 inner header is truncated."`.
- Type 0: require length `0`, set `*xml_offset = pos`, and return true.
- Type 1: require length `4`; read the little-endian stream id.
- Type 2: require `length > 0 && length <= KDBX_INNER_HEADER_KEY_MAX`; copy into `out->key` and set `key_size`.
- Type 3: skip the bytes.
- Unknown type: skip the bytes for forward compatibility.
- If the loop ends without a type-0 item, fail with `"The KDBX 4 inner header is truncated."`.

`kdbx_inner_header_init_protected_stream()`:

- id `0`: call `kdbx_protected_stream_reset(stream)` and return true.
- id `2`: `kdbx_protected_stream_init(stream, KDBXProtectedStreamSalsa20, header->key, header->key_size)`.
- id `3`: `kdbx_protected_stream_init(stream, KDBXProtectedStreamChaCha20, header->key, header->key_size)`.
- anything else: set `"Unsupported KDBX 4 inner random stream id."` and return false.
- Set an error when `kdbx_protected_stream_init()` fails.

Add `kdbx_inner_header.c` to the host Makefile `VENDOR_C` and to `CMakeLists.txt`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `make -C tests/host test_inner_header && ./tests/host/test_inner_header`
Expected: `inner header ok`.

- [ ] **Step 5: Re-run the full host tests**

Run: `make -C tests/host test`
Expected: all tests pass.

- [ ] **Step 6: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 7: Commit**

```bash
git add src/db/kdbx/kdbx_inner_header.h src/db/kdbx/kdbx_inner_header.c \
  tests/host/test_inner_header.c tests/host/Makefile CMakeLists.txt
git commit -m "feat: parse KDBX 4 inner header and protected stream"
```

---

### Task 6: Load XML into the KDBX group/entry model

**Files:**
- Create: `src/db/kdbx/kdbx_model_loader.h`
- Create: `src/db/kdbx/kdbx_model_loader.c`
- Create: `tests/host/test_model_loader.c`
- Modify: `tests/host/Makefile`
- Modify: `CMakeLists.txt`

**Interfaces:**
- Consumes: Task 1 `KDBXGroup`/`KDBXEntry` APIs, `xml_parser`, `kdbx_protected`, `kdbx_arena`.
- Produces:
  ```c
  bool kdbx_model_loader_build(
      const char* xml,
      size_t xml_size,
      KDBXProtectedStream* protected_stream,
      KDBXArena* arena,
      KDBXGroup** out_root,
      char* error,
      size_t error_size);
  ```

- [ ] **Step 1: Write the failing model-loader test**

Build an XML string in memory with this shape:

```xml
<KeePassFile>
  <Meta><DatabaseName>ignored</DatabaseName></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>Root</Name>
      <IconID>48</IconID>
      <Group>
        <UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID>
        <Name>Internet</Name>
        <IconID>48</IconID>
        <Entry>
          <UUID>AgICAgICAgICAgICAgICAg==</UUID>
          <IconID>0</IconID>
          <String><Key>Title</Key><Value>Example</Value></String>
          <String><Key>UserName</Key><Value>alice</Value></String>
          <String><Key>Password</Key><Value Protected="True">PASSWORD_A</Value></String>
          <String><Key>URL</Key><Value>https://example.com</Value></String>
          <String><Key>Notes</Key><Value>hello notes</Value></String>
          <String><Key>Custom</Key><Value Protected="True">CUSTOM_A</Value></String>
          <AutoType><DefaultSequence>{USERNAME}{TAB}{PASSWORD}</DefaultSequence></AutoType>
          <History>
            <Entry>
              <String><Key>Password</Key><Value Protected="True">HISTORY_B</Value></String>
            </Entry>
          </History>
        </Entry>
        <Entry>
          <UUID>AwMDAwMDAwMDAwMDAwMDAw==</UUID>
          <String><Key>Title</Key><Value>Second</Value></String>
          <String><Key>Password</Key><Value Protected="True">PASSWORD_C</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>
```

The test initializes a ChaCha20 `KDBXProtectedStream` with a fixed 32-byte key, encodes `"PASSWORD_A"`, `"CUSTOM_A"`, `"HISTORY_B"`, and `"PASSWORD_C"` in that exact order using a second stream, and substitutes the base64 results into the XML. Then it asserts:

- root name `Root`, child name `Internet`, child icon id `48`;
- entry `Example` has title, username, password, URL, notes, UUID, icon id, and custom field `Custom` with protected flag;
- the second entry's password decodes to `PASSWORD_C` even though a protected history value was skipped;
- history entries are not attached to the model.

Add failure tests: malformed base64, an XML depth greater than 64, and a value longer than 1 MiB. Each returns false with a non-empty error.

- [ ] **Step 2: Run the test to verify it fails**

Run: `make -C tests/host test_model_loader`
Expected: FAIL because the loader does not exist.

- [ ] **Step 3: Implement `kdbx_model_loader_build()`**

Use `xml_parser_alloc`, `xml_parser_set_callback_context`, `xml_parser_set_element_handlers`, `xml_parser_set_character_data_handler`, and `xml_parser_parse`. Keep a loader state with:

- `KDBXGroup* root`, `KDBXGroup* current_group`, `KDBXEntry* current_entry`;
- `KDBXEntry* current_history_entry_depth` or an `in_history` flag plus `skip_depth`;
- `in_string`, `in_autotype`, `in_value`, `in_key`;
- text buffers for element text, key, and value (`malloc`/`realloc`, 1 MiB cap);
- `bool value_protected`;
- `KDBXProtectedStream* stream`, `KDBXArena* arena`;
- `char* error`, `size_t error_size`.

Element handling:

- `Group`: allocate with `kdbx_group_alloc(arena)`. The first top-level group becomes `root`. Subsequent groups become `current_group->children` appended at the tail, with `parent` set and `next` set. Push as `current_group`.
- `/Group`: pop to `parent`.
- `Entry`: if `in_history`, increment `skip_depth` and do nothing. Otherwise allocate with `kdbx_entry_alloc(arena)`, set `parent` not applicable for entries, and prepend to `current_group->entries` (`entry->next = current_group->entries; current_group->entries = entry;`). Set `current_entry`.
- `/Entry`: if `in_history`, leave history mode; otherwise call `kdbx_group_restore_source_entry_order(root)` once at the end, not per entry, and clear `current_entry`.
- `History`: when inside an entry, enter history-skip mode. While in history-skip mode, still parse `<String>`/`<Value Protected="True">` and consume the protected value from the stream, but do not attach it to any model node.
- `Times`, `Binary`, `CustomData`, `Tags`, `DeletedObjects`, `Meta`: skip their contents. If a protected value appears inside a skipped section, consume it from the stream.
- `UUID`, `Name`, `IconID`, `Title`, `UserName`, `Password`, `URL`, `Notes`, `DefaultSequence`: accumulate character data and apply on the matching end tag.
- `String`: reset key/value buffers and set `in_string`.
- `Key`: accumulate into the key buffer.
- `Value`: record `Protected="True"`/`"true"` from the attributes; accumulate into the value buffer.
- `AutoType`: set `in_autotype`; `DefaultSequence` applies to `current_entry->autotype_sequence`.

On `</String>`:

- If `key` is one of `Title`, `UserName`, `Password`, `URL`, `Notes`, apply the standard field:
  - `Title`: `kdbx_entry_set_title(entry, arena, value)`.
  - `UserName`, `Password`, `URL`, `Notes`: `kdbx_entry_set_loaded_text(entry, mask, value, len)`.
- Otherwise, if `value` is non-empty, create a custom field:
  ```c
  KDBXFieldRef ref = {0, (uint16_t)value_len};
  KDBXCustomField* field = kdbx_entry_add_custom_field_ex(
      entry, arena, key, &ref, value_protected);
  if(field == NULL || !kdbx_custom_field_set_loaded_text(field, value, value_len)) fail;
  ```
  Skip empty custom values because `kdbx_entry_add_custom_field_ex` requires `plain_len > 0`.
- For protected values, decode with `kdbx_protected_value_decode(stream, base64, ...)`. For history values, call `kdbx_protected_value_discard(stream, base64)`. If decoding fails, set `"A protected value could not be decoded."` and fail.

On `</UUID>`:

- Group: `kdbx_group_set_uuid(group, arena, text)`.
- Entry: `kdbx_entry_set_uuid(entry, arena, text)`.

On `</Name>`: `kdbx_group_set_name(current_group, arena, text)`.
On `</IconID>`: parse with `strtoul`; clamp to `0..KDBX_ICON_ID_COUNT-1`, otherwise use the default. Apply to `current_group->icon_id` or `current_entry->icon_id`.

On parse failure from `xml_parser_get_last_error()`, copy the message into `error` and fail.

Depth: track element depth; fail when it exceeds 64.

At the end, set `*out_root = root`, call `kdbx_group_restore_source_entry_order(root)`, and free all text buffers and the XML parser. On any failure, `*out_root = NULL`, free the text buffers/parser, call `kdbx_group_free(root)` if it is non-NULL, and return false. The caller still owns and frees the arena.

Add `kdbx_model_loader.c` to the host Makefile and `CMakeLists.txt`, and add `test_model_loader` to the test target.

- [ ] **Step 4: Run the test to verify it passes**

Run: `make -C tests/host test_model_loader && ./tests/host/test_model_loader`
Expected: `model loader ok`.

- [ ] **Step 5: Re-run the full host tests**

Run: `make -C tests/host test`
Expected: all tests pass.

- [ ] **Step 6: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 7: Commit**

```bash
git add src/db/kdbx/kdbx_model_loader.h src/db/kdbx/kdbx_model_loader.c \
  tests/host/test_model_loader.c tests/host/Makefile CMakeLists.txt
git commit -m "feat: load KDBX 4 XML into the library model"
```

---

### Task 7: Add end-to-end fixture host tests

**Files:**
- Create: `tests/data/kdbx4-argon2id.kdbx`
- Create: `tests/data/kdbx4-aes.kdbx`
- Create: `tests/data/README.md`
- Create: `tests/host/test_open_fixture.c`
- Modify: `tests/host/Makefile`

**Interfaces:**
- Consumes: Tasks 1–6 complete read path.
- Produces: a committed host test that proves correct password, protected values, wrong password, and both KDFs.

- [ ] **Step 1: Add the fixtures and data README**

Copy the prepared fixtures:

```bash
mkdir -p tests/data
cp /tmp/opencode/fixture.kdbx tests/data/kdbx4-argon2id.kdbx
cp /tmp/opencode/fixture-aes.kdbx tests/data/kdbx4-aes.kdbx
sha256sum tests/data/kdbx4-argon2id.kdbx tests/data/kdbx4-aes.kdbx
```

If `/tmp/opencode` is unavailable, generate the Argon2id fixture with pykeepass 4.2.0:

```python
from pykeepass import create_database
kp = create_database("tests/data/kdbx4-argon2id.kdbx", password="testpass")
group = kp.add_group(kp.root_group, "Internet")
kp.add_entry(group, "Example", "alice", "s3cret!",
             url="https://example.com", notes="hello notes")
kp.save()
```

The AES-KDF fixture must be generated with a KeePass client that can select AES-KDF; the committed binary is the source of truth for the host test.

`tests/data/README.md` records the password, contents, KDF type, and the `sha256sum` of each fixture.

- [ ] **Step 2: Write the failing end-to-end test**

`tests/host/test_open_fixture.c` implements:

```c
static void composite_for_password(const char* password, uint8_t out[32]) {
    uint8_t first[32];
    sha256_Raw((const uint8_t*)password, strlen(password), first);
    sha256_Raw(first, sizeof(first), out);
}

static bool collect_payload(const uint8_t* data, size_t size, void* context) {
    /* grow a malloc buffer by realloc; return false on allocation failure */
}
```

For each fixture:

1. `kdbx_parser_alloc()`, `kdbx_parser_process_file(parser, path)`.
2. `kdbx_parser_derive_key_from_composite(parser, composite, 32, cipher, 32, hmac, 64)`.
3. `kdbx_parser_verify_header(parser, hmac, 64) == KDBXHeaderVerifyOk`.
4. `kdbx_parser_stream_payload(parser, cipher, 32, hmac, 64, collect_payload, &buffer)`.
5. `kdbx_inner_header_parse(buffer.data, buffer.size, &xml_offset, &inner, error, sizeof(error))`.
6. `kdbx_inner_header_init_protected_stream(&inner, &stream, error, sizeof(error))`.
7. `KDBXArena* arena = kdbx_arena_alloc(16 * 1024, NULL, 0);`
8. `kdbx_model_loader_build((const char*)buffer.data + xml_offset, buffer.size - xml_offset, &stream, arena, &root, error, sizeof(error))`.
9. Assert root name `Root`, find child `Internet`, find entry `Example`, and assert username `alice`, password `s3cret!`, URL, notes.
10. Free `root` with `kdbx_group_free`, free the arena, free the buffer, free the parser, and zero all key buffers.

Wrong password test:

```c
composite_for_password("wrong", composite);
assert(kdbx_parser_derive_key_from_composite(parser, composite, 32,
                                             cipher, 32, hmac, 64));
assert(kdbx_parser_verify_header(parser, hmac, 64) ==
       KDBXHeaderVerifyHmacMismatch);
```

Add `test_open_fixture` to the Makefile with `test: ... && ./test_open_fixture`.

- [ ] **Step 3: Run the test to verify it fails**

Run: `make -C tests/host test_open_fixture`
Expected: FAIL while fixtures or helpers are missing.

- [ ] **Step 4: Implement the test helpers and make it pass**

Run: `make -C tests/host test_open_fixture && ./tests/host/test_open_fixture`
Expected: `open fixture ok` and both fixtures open.

- [ ] **Step 5: Re-run the full host tests**

Run: `make -C tests/host test`
Expected: all tests pass.

- [ ] **Step 6: Commit**

```bash
git add tests/data tests/host/test_open_fixture.c tests/host/Makefile
git commit -m "test: add KDBX 4 host fixture coverage"
```

---

### Task 8: Add the C++ adapter and map the library model into KeePassB

**Files:**
- Create: `src/db/kdbx/Kdbx4Reader.h`
- Create: `src/db/kdbx/Kdbx4Reader.cpp`
- Create: `src/db/v4/ProgressBoundsV4.h`
- Create: `src/db/v4/ProgressBoundsV4.cpp`
- Modify: `src/db/v4/PwDatabaseV4.cpp` (remove local progress-bound definitions, include the new header)
- Modify: `src/util/ProgressObserver.h` (add `friend class Kdbx4Reader;`)
- Modify: `CMakeLists.txt`

**Interfaces:**
- Consumes: Tasks 1–7 read path; `PwGroupV4`, `PwEntryV4`, `PwUuid`, `ProgressObserver`.
- Produces:
  ```cpp
  struct Kdbx4ReadResult {
      enum Status { Success, InvalidCredentials, FormatError, ResourceError };
      Status status;
      QString message;
      PwGroupV4* rootGroup; /* caller owns on Success */
  };

  class Kdbx4Reader {
  public:
      static Kdbx4ReadResult read(const QString& filePath,
                                  const QByteArray& compositeKey,
                                  PwDatabaseV4* database,
                                  ProgressObserver* progress);
  };
  ```

- [ ] **Step 1: Write the adapter header and a compiling stub**

Create `Kdbx4Reader.h` with the result struct and class declaration. Create `Kdbx4Reader.cpp` with a stub `read()` that returns `FormatError` and a message. Add both to `CMakeLists.txt`. Run the BB10 compile-only build; it should compile the stub.

- [ ] **Step 2: Implement the progress bounds extraction**

Create `ProgressBoundsV4.h/.cpp` and move the `UNLOCK_PROGRESS_*` and `SAVE_PROGRESS_*` definitions from `src/db/v4/PwDatabaseV4.cpp` into the new `.cpp`. Include the header from `PwDatabaseV4.cpp` and add `ProgressBoundsV4.cpp` to `CMakeLists.txt`. Add `friend class Kdbx4Reader;` to `ProgressObserver`.

- [ ] **Step 3: Implement `Kdbx4Reader::read()`**

The method performs, in order:

1. `progress->setPhaseProgressBounds(UNLOCK_PROGRESS_KEY_TRANSFORM);`
2. `KDBXParser* parser = kdbx_parser_alloc();` — on `NULL`, return `ResourceError` with `"Not enough memory to open this database."`.
3. `kdbx_parser_process_file(parser, filePath.toUtf8().constData())` — on failure, return `FormatError` with the parser error.
4. `kdbx_parser_set_kdf_progress_callback()` with a callback that calls `progress->setPhaseProgressRawTarget(total)` once and `progress->setProgress(current)`; the callback context is a small struct holding `ProgressObserver*` and the total.
5. `kdbx_parser_derive_key_from_composite(parser, compositeKey.constData(), compositeKey.size(), cipherKey, 32, hmacKey, 64)` — map resource-looking errors (`RAM`, `memory`, `Argon2`) to `ResourceError`, otherwise `FormatError`.
6. `kdbx_parser_verify_header(parser, hmacKey, 64)`:
   - `KDBXHeaderVerifyHmacMismatch` -> `InvalidCredentials` with `"Wrong password or key file."`;
   - `KDBXHeaderVerifyHashMismatch` -> `FormatError` with `"The database header is damaged."`;
   - other failures -> `FormatError`.
7. `progress->setPhaseProgressBounds(UNLOCK_PROGRESS_DECRYPTION);`
8. `kdbx_parser_stream_payload()` with a `realloc`-based callback buffer capped by the parser. If the callback failed, return `ResourceError`.
9. `kdbx_inner_header_parse()` and `kdbx_inner_header_init_protected_stream()` — failures return `FormatError`.
10. `progress->setPhaseProgressBounds(UNLOCK_PROGRESS_XML_PARSING);`
11. `KDBXArena* arena = kdbx_arena_alloc(16 * 1024, NULL, xmlSize * 2 + 1024 * 1024);` — if allocation fails, `ResourceError`.
12. `kdbx_model_loader_build()` — on failure, return `ResourceError` if `kdbx_arena_budget_failed(arena)`, otherwise `FormatError`.
13. Map the C tree into Qt objects with recursive helpers:
    - `mapGroup(const KDBXGroup*, PwDatabaseV4*)` creates `new PwGroupV4()`, sets UUID (`PwUuid::fromBase64`, replaced with `PwUuid::create()` when empty/all-zero), name (`QString::fromUtf8`), icon id, and `setDatabase(database)`.
    - Entries: `new PwEntryV4()`, set title/username/password/url/notes, UUID, icon id. For custom fields, iterate `kdbx_entry_get_custom_fields()`, read `field->key`, `field->value`, `field->protected_value`, and call `entry->setExtraField(NULL, key, value, protected)`. Skip custom fields whose `value` is `NULL`.
    - Children: recursively map each `KDBXGroup` in `children` and call `parent->addSubGroup(child)`. Entries: call `parent->addEntry(entry)`.
14. On any mapping failure, delete the partially built root and return `ResourceError` or `FormatError`.
15. Free the C tree with `kdbx_group_free(root)` and `kdbx_arena_free(arena)` on every path after mapping.
16. `memzero` the cipher key, HMAC key, and payload buffer before returning.

The adapter runs on the UI thread; do not create threads.

- [ ] **Step 4: Verify the adapter compiles for BB10**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add src/db/kdbx/Kdbx4Reader.h src/db/kdbx/Kdbx4Reader.cpp \
  src/db/v4/ProgressBoundsV4.h src/db/v4/ProgressBoundsV4.cpp \
  src/db/v4/PwDatabaseV4.cpp src/util/ProgressObserver.h CMakeLists.txt
git commit -m "feat: add KDBX 4 reader and model mapping"
```

---

### Task 9: Integrate KDBX 4 into `PwDatabaseV4` and enforce read-only

**Files:**
- Modify: `src/db/PwDatabase.h`
- Modify: `src/db/PwDatabase.cpp`
- Modify: `src/db/v4/PwDatabaseV4.h`
- Modify: `src/db/v4/PwDatabaseV4.cpp`
- Modify: `src/db/v4/DefsV4.h`
- Modify: `CMakeLists.txt` if new files are added
- Test: BB10 compile-only plus the Task 10 manual checklist

**Interfaces:**
- Consumes: Task 8 `Kdbx4Reader`.
- Produces:
  - `virtual bool PwDatabase::isReadOnly() const` (default `false`).
  - `bool PwDatabaseV4::isReadOnly() const` returning `_kdbx4ReadOnly`.
  - `PwDatabaseFacade::isEditable()` returns `false` for read-only databases.
  - `PwDatabaseV4::save()` and `PwDatabaseV4::changeMasterKey()` refuse read-only databases.
  - `PwDatabaseFacade::save()` refuses before any backup/write.

- [ ] **Step 1: Write the failing integration checks**

There is no host Qt, so the integration test is the BB10 compile plus a manual check. Add the following assertions to the Task 10 checklist and treat them as the failing test:

- Opening a KDBX 4 fixture must call `loadKdbx4()` and set `_kdbx4ReadOnly`.
- `isEditable()` must return `false`.
- `save()` must emit `dbSaveError` and not create a `.bak` file.
- `changeMasterKey()` must fail without writing.

Run the compile-only build before making changes; the new `isReadOnly()` declarations do not exist yet.

- [ ] **Step 2: Add the read-only API**

In `PwDatabase.h`:

```cpp
virtual bool isReadOnly() const;
```

In `PwDatabase.cpp`:

```cpp
bool PwDatabase::isReadOnly() const { return false; }
```

In `PwDatabase.h`'s `ErrorCode` enum, add:

```cpp
READ_ONLY_DATABASE = 0x09,
```

In `ErrorCodesV4`, add:

```cpp
KDBX4_FORMAT_ERROR   = 0xB0,
KDBX4_RESOURCE_ERROR = 0xB1,
```

In `PwDatabaseV4.h`, add:

```cpp
bool _kdbx4ReadOnly;
bool loadKdbx4();
virtual bool isReadOnly() const;
```

Initialize `_kdbx4ReadOnly(false)` in the constructor and reset it to `false` in `PwDatabaseV4::clear()`.

- [ ] **Step 3: Branch on the version word in `load()`**

Replace the body of `PwDatabaseV4::load()` with:

```cpp
if (!buildCompositeKey(getPasswordBytes(password), keyFileData, combinedKey)) {
    emit dbLoadError(tr("Cryptographic library error", "Generic error message from a cryptographic library"), COMPOSITE_KEY_ERROR);
    return;
}

if (dbFileData.size() >= 12) {
    const quint32 version = (quint8)dbFileData.at(8) |
                            ((quint32)(quint8)dbFileData.at(9) << 8) |
                            ((quint32)(quint8)dbFileData.at(10) << 16) |
                            ((quint32)(quint8)dbFileData.at(11) << 24);
    if ((version >> 16) == 4) {
        if (loadKdbx4()) {
            emit dbUnlocked();
        } else {
            emit dbLocked();
        }
        return;
    }
}

if (readDatabase(dbFileData)) {
    emit dbUnlocked();
} else {
    emit dbLocked();
}
```

- [ ] **Step 4: Implement `loadKdbx4()`**

```cpp
bool PwDatabaseV4::loadKdbx4() {
    const Kdbx4ReadResult result = Kdbx4Reader::read(
        getDatabaseFilePath(), combinedKey, this, this);

    switch (result.status) {
    case Kdbx4ReadResult::Success:
        _rootGroup = result.rootGroup;
        _kdbx4ReadOnly = true;
        return true;
    case Kdbx4ReadResult::InvalidCredentials:
        emit invalidPasswordOrKey();
        return false;
    case Kdbx4ReadResult::ResourceError:
        emit dbLoadError(result.message, ErrorCodesV4::KDBX4_RESOURCE_ERROR);
        return false;
    case Kdbx4ReadResult::FormatError:
    default:
        emit dbLoadError(result.message, ErrorCodesV4::KDBX4_FORMAT_ERROR);
        return false;
    }
}
```

- [ ] **Step 5: Refuse writes**

At the top of `PwDatabaseV4::save()`:

```cpp
if (_kdbx4ReadOnly) {
    emit dbSaveError(tr("This KDBX 4 database is read-only in this version."),
                     READ_ONLY_DATABASE);
    return false;
}
```

At the top of `PwDatabaseV4::changeMasterKey()`:

```cpp
if (_kdbx4ReadOnly) {
    emit dbSaveError(tr("The master key of a read-only KDBX 4 database cannot be changed."),
                     READ_ONLY_DATABASE);
    return false;
}
```

- [ ] **Step 6: Enforce read-only at the facade**

In `PwDatabaseFacade::isEditable()`:

```cpp
return db && !isDemoDatabase() && !db->isReadOnly();
```

In `PwDatabaseFacade::save()`, after the locked check:

```cpp
if (db->isReadOnly()) {
    emit dbSaveError(tr("This KDBX 4 database is read-only in this version."),
                     PwDatabase::READ_ONLY_DATABASE);
    return false;
}
```

`PwDatabaseFacade::changeMasterKey()` already returns false when `db->changeMasterKey()` refuses, so it will not reach `save()`.

- [ ] **Step 7: Verify the BB10 compile-only build**

Run the Global Constraints compile-only command.
Expected: exit 0.

- [ ] **Step 8: Commit**

```bash
git add src/db/PwDatabase.h src/db/PwDatabase.cpp src/db/v4/PwDatabaseV4.h \
  src/db/v4/PwDatabaseV4.cpp src/db/v4/DefsV4.h
git commit -m "feat: open KDBX 4 databases read-only"
```

---

### Task 10: Final verification, licences, and manual device checklist

**Files:**
- Modify: `src/db/kdbx/README.md`
- Modify: `LICENSE.txt` or add a root `THIRD_PARTY_LICENSES.md`
- No new code

**Interfaces:**
- Consumes: all previous tasks.
- Produces: a shippable bar and a recorded verification result.

- [ ] **Step 1: Write the provenance README**

`src/db/kdbx/README.md` records:

- FlipPass URL and commit `773d61e6a6be1e27724418bf0906e8a6aadb0793`.
- Argon2 URL and commit `f57e61e19229e23c4445b85494dbf7c07de721cb`.
- The exact local patches: parser hardening, Argon2 KDF parsing/derivation, composite-key derivation, header hash/HMAC verification, output-limit overrides.
- The files that are local, not upstream: `kdbx_inner_header.*`, `kdbx_model_loader.*`, `Kdbx4Reader.*`, `platform/*`.
- The GPL-3.0 and CC0/Apache-2.0 licence paths.
- A notice that the combined distributed binary is GPL-3.0.

Add a short root-level `THIRD_PARTY_LICENSES.md` pointing at `src/db/kdbx/LICENSE-FlipPass-GPL-3.0.txt` and `src/db/kdbx/LICENSE-Argon2.txt`.

- [ ] **Step 2: Run the complete host test suite**

Run: `make -C tests/host test`
Expected: every test binary passes and prints its `ok` line.

- [ ] **Step 3: Run the full BB10 build**

Run the Global Constraints full-build command.
Expected:

```text
build/cmake/arm/o.le-v7-g/KeePassB
build/org.KeepPassB.bar
```

The bar name may differ if the pre-existing app-ID change is present; verify the produced `.bar` file.

- [ ] **Step 4: Manual device checks**

Record pass/fail for each:

- Open a KDBX 4 Argon2id/AES256/gzip fixture; the group tree shows `Root` and `Internet`, and `Example` opens.
- Copy the `Example` password and verify it matches `s3cret!`.
- Verify edit, delete, save, and change-master-key controls are disabled.
- Try any remaining save/change-master-key entry point; verify a clear refusal and no file write or `.bak` file.
- Open `assets/demo.kdbx` (KDBX 3.1), edit an entry, and save; verify it still works.
- Open a KDBX 4 file with the wrong password; verify `invalidPasswordOrKey`, no crash, and no stale unlocked state.
- Open a database above the 64 MiB output limit; verify a clean error.
- Search the app logs for passwords, keys, protected values, or decrypted XML; verify none appear.

- [ ] **Step 5: Check the working tree**

Run: `git status --short`
Expected: only intended changes; the pre-existing `assets/main.qml` and `bar-descriptor.xml` changes remain untouched.

- [ ] **Step 6: Commit the documentation**

```bash
git add src/db/kdbx/README.md THIRD_PARTY_LICENSES.md
git commit -m "docs: record KDBX 4 vendor provenance and licences"
```

---

## Plan Self-Review

- **Spec coverage:** Goals 4.0/4.1, password/key-file/both, AES-KDF/Argon2d/Argon2id, AES256/ChaCha20, none/gzip, protected values, group/entry mapping, read-only, clean errors, and BB10 build are covered by Tasks 1–10. Non-goals remain unimplemented. The vendor layout, build changes, shim, gzip adapter, KDF, composite key, header verification, inner header, model loader, mapping, progress, and error mapping each have an owning task.
- **Step scan:** Every step has one checkable result. Test steps contain assertions and exact commands; code steps name the function signature and the values the spec pins; verification steps name the command and expected output.
- **Type consistency:** `KDBXKdfTypeArgon2d/Argon2id`, `KDBXKdfParameters` fields, `KDBXHeaderVerifyResult`, `KDBXInnerHeader`, `kdbx_model_loader_build`, and `Kdbx4ReadResult` are introduced once and reused consistently.
- **Review focus:** The five input classes in the Review Focus section each have an owning task and a test or manual check.
- **Proportion:** The plan stays at the interface/behaviour level; the largest code blocks are the short host tests and the shim/Makefile scaffolding, not full implementations of the vendored engine or loader.
