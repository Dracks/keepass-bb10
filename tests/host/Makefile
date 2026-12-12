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
  $(VENDOR)/kdbx_inner_header.c $(VENDOR)/kdbx_model_loader.c \
  $(VENDOR)/argon2/src/argon2.c $(VENDOR)/argon2/src/core.c \
  $(VENDOR)/argon2/src/encoding.c $(VENDOR)/argon2/src/ref.c \
  $(VENDOR)/argon2/src/blake2/blake2b.c \
  $(VENDOR)/platform/stubs.c $(VENDOR)/platform/kdbx_gzip_zlib.c

TESTS := test_smoke test_gzip test_parser_hardening test_kdf_params test_header_verify test_inner_header test_model_loader test_open_fixture

all: $(TESTS)

test_smoke: test_smoke.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_gzip: test_gzip.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_parser_hardening: test_parser_hardening.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_kdf_params: test_kdf_params.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_header_verify: test_header_verify.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_inner_header: test_inner_header.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_model_loader: test_model_loader.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_open_fixture: test_open_fixture.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

# Diagnostic helper; not part of the automatic suite because it needs an
# external database path on the command line.
test_open_db: test_open_db.c $(VENDOR_C)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test: $(TESTS)
	./test_smoke
	./test_gzip
	./test_parser_hardening
	./test_kdf_params
	./test_header_verify
	./test_inner_header
	./test_model_loader
	./test_open_fixture

clean:
	rm -f $(TESTS) test_open_db

.PHONY: all test clean
