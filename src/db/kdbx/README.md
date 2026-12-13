# vendored KDBX 4 read path

This directory vendors the minimal KDBX read path used by KeePass Berry to open
KeePass 2.x / KDBX 4 databases read-only. Saving KDBX 4 is intentionally not
implemented; KDBX 4 databases are opened read-only.

## Upstream sources

- FlipPass: https://github.com/Arckanos/FlipPass
  - Commit: `773d61e6a6be1e27724418bf0906e8a6aadb0793`
  - Licence: GPL-3.0-only (`LICENSE-FlipPass-GPL-3.0.txt`)
  - Files copied into `kdbx/`: `aes*`, `brg_endian.h`, `byte_order.h`,
    `hmac.*`, `memzero.*`, `sha2.*`, `kdbx_arena.*`, `kdbx_constants.h`,
    `kdbx_data.*`, `kdbx_gzip.h`, `kdbx_hash.h`, `kdbx_includes.h`,
    `kdbx_kdf_params.*`, `kdbx_parser.*`, `kdbx_protected.*`,
    `kdbx_vault.h`, `xml_parser.*`.
  - Not vendored: `kdbx_vault.c`, `kdbx_open_*`, `kdbx_header_scan.*`,
    miniz files, Flipper app/plugin code.

- Argon2 reference implementation: https://github.com/P-H-C/phc-winner-argon2
  - Commit: `f57e61e19229e23c4445b85494dbf7c07de721cb`
  - Licence: CC0-1.0 OR Apache-2.0 (`LICENSE-Argon2.txt`)
  - Files copied into `argon2/`: `include/argon2.h`, `src/argon2.c`,
    `src/core.*`, `src/encoding.*`, `src/ref.c`, `src/thread.h`,
    `src/blake2/*`.

## Local files (not upstream)

- `flippass_build_config.h`: feature/limit overrides for KeePass Berry.
- `platform/`: minimal Flipper/POSIX shim and zlib gzip adapter.
- `kdbx_inner_header.*`: KDBX 4 inner-header parsing and protected-stream setup.
- `kdbx_model_loader.*`: streaming XML-to-model builder (`KDBXGroup`/`KDBXEntry`).
- `Kdbx4Reader.*`: C++ adapter that runs the read path and maps the C model into
  KeePass Berry's `PwGroupV4`/`PwEntryV4` objects.

## Local patches to vendored code

- **Parser hardening:** allocation helpers return `NULL` instead of aborting,
  `free(NULL)` is safe, header errors survive a reset, file-open errors are
  reported, and header/KDF field sizes plus the compressed payload are bounded
  (`KDBX_MAX_HEADER_FIELD_SIZE`, `KDBX_MAX_KDF_PARAMETERS_SIZE`,
  `KDBX_MAX_PAYLOAD_SIZE`).
- **Argon2 KDF:** parses Argon2d/Argon2id KDF UUIDs and `M`/`I`/`P`/`V`
  parameters, validates them, and derives the transformed key with the vendored
  Argon2 reference implementation (`ARGON2_NO_THREADS`).
- **Composite-key derivation:** `kdbx_parser_derive_key_from_composite()` takes
  the 32-byte KeePass composite key, runs the header's KDF (AES-KDF or Argon2),
  and produces the 32-byte cipher key and 64-byte HMAC key.
- **Header verification:** `kdbx_parser_verify_header()` recomputes the SHA-256
  header hash and the HMAC-SHA256 with
  `SHA512(0xFF*8 || SHA512(masterSeed || transformedKey || 0x01))`, restoring the
  stream afterwards.
- **Output limits:** `flippass_build_config.h` raises the output/payload limits
  to 64 MiB for KeePass Berry while keeping the header and KDF limits small.
- **Platform shim:** `platform/` provides the Flipper Zero APIs used by the
  parser (`furi`, `storage`, `stream`) and a zlib-backed gzip inflater so the
  engine builds on BB10 and on the host tests.

## Licence

FlipPass is GPL-3.0-only and Argon2 is CC0-1.0 OR Apache-2.0. KeePass Berry itself is
MIT-licensed. GPL-3.0 and MIT are compatible in the GPL direction: the combined
distributed binary (KeePass Berry + this vendored engine) must be distributed under
**GPL-3.0**. See `LICENSE-FlipPass-GPL-3.0.txt`, `LICENSE-Argon2.txt`, and
`THIRD_PARTY_LICENSES.md` at the repository root.
