# KDBX 4 read-only support for KeePassB

Status: proposed
Date: 2026-12-03
Target: BlackBerry OS 10, `bb10-arm` (XIAZY/blackberry10-toolchain)

## 1. Intent

KeePassB currently opens only KDBX 3.1 databases. Modern KeePass clients write
KDBX 4, often with Argon2id and ChaCha20, so users cannot open their current
databases on a BlackBerry 10 device.

This change adds read-only KDBX 4 opening by adapting the `kdbx/` engine from
FlipPass instead of growing the existing `PwDatabaseV4` crypto/parser in place.
The first milestone is deliberately narrow: open a KDBX 4 file, decrypt it,
and display groups and entries in the existing UI. Saving KDBX 4 is not part of
this milestone.

The long-term goal is to move all KeePass database handling (KDBX 3.1, KDBX 4,
read and later write) into the same library layer. This design is the first
step on that path, so the integration is structured so later format work grows
inside the library rather than spreading further into the app.

## 2. Goals

- Open KDBX 4.0 and 4.1 files on BB10.
- Support password, key file, and password + key file composite keys.
- Support the KDBX 4 KDFs: AES-KDF, Argon2d, and Argon2id.
- Support AES-256 and ChaCha20 payload ciphers.
- Support no compression and gzip compression.
- Decode protected values using the KDBX 4 inner header stream.
- Load group names, group UUIDs, group icons, entry standard fields, entry
  UUIDs, entry icons, and entry custom fields.
- Keep KDBX 3.1 behaviour unchanged.
- Make KDBX 4 databases visibly and enforceably read-only.
- Fail cleanly for wrong credentials, unsupported files, malformed data, and
  out-of-memory conditions.
- Produce a working `org.KeepPassB.bar` from the existing BB10 build.

## 3. Non-goals

- Writing or saving KDBX 4.
- Changing the master key of an opened KDBX 4 database.
- KDBX 3.1 migration to the new library in this milestone.
- Reading history, attachments, tags, custom icons, entry colours, auto-type
  associations, group notes, timestamps, recycle-bin state, or deleted-object
  records in the first milestone.
- New UI screens or a new database browser.
- Background/threaded unlock (accepted as a follow-up; see risks).
- New build documentation beyond this design.

## 4. Anti-goals

- A "best effort" load that silently drops fields and then lets the user save
  a truncated database.
- Two independent KDBX 4 implementations in the app.
- Reimplementing Argon2, HMAC block streams, or ChaCha20 inside the app.
- Logging passwords, keys, protected values, or decrypted XML.
- Raising the parser's limits so far that a malicious file can exhaust the
  device without a clear error.

## 5. Constraints

- The app targets Qt 4 / Cascades and is built with
  `-std=gnu++98 -fno-exceptions -fno-rtti`; the database layer adds `-frtti`.
  New C++ code must fit that dialect.
- The project currently declares `LANGUAGES CXX`; the vendored C sources need
  C enabled and a C99-compatible compilation mode.
- The app already links `z`, so the vendored gzip adapter can use zlib instead
  of FlipPass's paged miniz implementation.
- The existing unlock flow is synchronous and path-based at the facade:
  `PwDatabaseFacade::unlock()` calls `db->setDatabaseFilePath(path)` before
  `db->load(...)`, so the FlipPass path-based parser can be used.
- FlipPass `kdbx/` is GPL-3.0. KeePassB is MIT. Linking GPL-3.0 code makes the
  combined distributed work subject to GPL-3.0. This was accepted by the
  project owner; the vendored sources and their licences must ship with the
  app source.
- Argon2 reference code is CC0-1.0 / Apache-2.0 at the user's option; both are
  compatible with the intended distribution.

## 6. Approaches considered

### Approach 1: Library for the container, KeePassB for XML and model

Use the vendored library only to verify/decrypt the KDBX 4 payload, then parse
the XML with KeePassB's `QXmlStreamReader` and existing V4 model code.

Trade-off: this keeps KeePassB's rich model, but it requires reimplementing the
KDBX 4 inner-header handling and protected-value stream in the app, and it
leaves most database knowledge outside the library. It works against the
long-term goal and duplicates exactly the fragile parts the library already
implements.

### Approach 2: Library end to end, map its model into KeePassB (chosen)

Vendor the FlipPass `kdbx/` parser, KDF, protected-value, XML parser, and model
types. Add a thin app-side adapter that opens the file, derives keys from
KeePassB's composite key, decrypts the payload, builds the library's
`KDBXGroup`/`KDBXEntry` tree, and maps that tree into `PwGroupV4`/`PwEntryV4`.

Trade-off: the library model is intentionally thinner than KeePassB's, so the
first milestone is visibly lossy (no times, history, attachments, tags, custom
icons, or Meta). That loss is acceptable because the database is read-only and
because the mapper is the natural place to grow as the library model grows. It
also puts the actual KeePass format work in one reusable layer, which is the
stated end goal.

### Approach 3: Extend `PwDatabaseV4` directly

Add Argon2, HMAC block verification, KDBX 4 headers, and ChaCha20 to the
existing V4 implementation.

Trade-off: no new dependency and no model loss, but it rebuilds a large amount
of security-sensitive format code in the app and directly contradicts the goal
of moving database handling into the library. Rejected.

**Decision:** approach 2, chosen by the project owner before this document.

## 7. Architecture

### 7.1 Vendor layout

```text
src/db/kdbx/
├── README.md                     provenance, upstream commit, local patches, licences
├── flippass_build_config.h       local feature switches (logs off, no paging)
├── kdbx/                         vendored FlipPass kdbx subset
│   ├── kdbx_parser.{h,c}
│   ├── kdbx_kdf_params.{h,c}
│   ├── kdbx_protected.{h,c}
│   ├── kdbx_data.{h,c}
│   ├── kdbx_arena.{h,c}
│   ├── xml_parser.{h,c}
│   ├── kdbx_constants.h
│   ├── kdbx_gzip.h               declaration only; implementation is local
│   ├── kdbx_hash.h
│   ├── aes*.{h,c}
│   ├── sha2.{h,c}
│   ├── hmac.{h,c}
│   ├── memzero.{h,c}
│   └── byte_order.h / brg_endian.h
├── argon2/                       vendored Argon2 reference implementation + licence
├── platform/                     local BB10/POSIX Flipper shim
│   ├── include/furi.h
│   ├── include/furi_hal.h
│   ├── include/furi_hal_random.h
│   ├── include/gui/gui.h
│   ├── include/gui/view_dispatcher.h
│   ├── include/storage/storage.h
│   ├── include/toolbox/stream/{stream.h,file_stream.h}
│   ├── stubs.c                   storage/stream, records, ticks, random, logs
│   └── kdbx_gzip_zlib.c          kdbx_gzip_emit_stream on top of zlib
├── kdbx_model_loader.{h,c}       local XML -> KDBXGroup builder (not upstream)
└── Kdbx4Reader.{h,cpp}           local C++ decrypt/build/map adapter
```

Only the read path is vendored. The vault, open-profile, header-scan, paged
miniz, and file-backed FlipPass storage paths are not brought over. `kdbx_data.h`
depends on `kdbx_vault.h` for `KDBXFieldRef`, so that header is vendored as a
type definition even though the vault implementation is not.

The provenance README records:

- FlipPass upstream commit `773d61e6a6be1e27724418bf0906e8a6aadb0793`.
- Argon2 upstream commit `f57e61e19229e23c4445b85494dbf7c07de721cb`.
- The exact local patches (section 7.4).
- GPL-3.0 and CC0/Apache-2.0 licence copies.

### 7.2 Build changes

- Change `project(KeePassB LANGUAGES CXX)` to `LANGUAGES C CXX`.
- Add all vendored C sources and the local C adapter sources to
  `KEEPASSB_SOURCES`.
- Add include directories for the vendor root, `kdbx/`, `platform/include`,
  and `argon2/include`.
- Compile C sources as C99; keep the C++ sources in the current dialect.
- Define `ARGON2_NO_THREADS` for the first milestone to avoid pthread
  interaction and keep the port small. Argon2 parallelism still works
  internally in sequential mode.
- Keep the existing `z`, `m`, Qt4, and BB10 libraries.

No new external package is required.

### 7.3 Data flow

```text
PwDatabaseFacade::unlock(path, password, keyFilePath)
  -> reads file bytes (existing)
  -> createDatabaseInstance() picks PwDatabaseV4 by signature (existing)
  -> db->setDatabaseFilePath(path) (existing)
  -> PwDatabaseV4::load(dbFileData, password, keyFileData)
       -> buildCompositeKey(...) (existing, handles password/key file/both)
       -> inspect version at offset 8
          -> KDBX 3.x: existing readDatabase() path, unchanged
          -> KDBX 4.x: loadKdbx4(...)
               -> Kdbx4Reader::read(path, compositeKey, ...)
                    -> kdbx_parser_process_file(parser, path)
                    -> kdbx_parser_derive_key_from_composite(...)
                    -> kdbx_parser_stream_payload(...) into a capped buffer
                    -> parse inner header, init protected-value stream
                    -> kdbx_model_loader_build(xml, stream, &root)
                    -> map KDBXGroup/KDBXEntry -> PwGroupV4/PwEntryV4
                    -> free library tree/arena
               -> assign _rootGroup
       -> emit dbUnlocked() / dbLoadError() / invalidPasswordOrKey()
```

The facade continues to read the file for format detection and for the
existing KDBX 3.1 path. The KDBX 4 parser then reopens the file by path. The
file is user-selected and the app has just read it; the double read is accepted
for this milestone. An in-memory stream backend can be added to the library
later if the TOCTOU window or extra read becomes a problem.

### 7.4 Library patches carried locally

The vendored copy is not pristine upstream. The following patches are required
and must be recorded in the vendor README:

1. **Argon2 KDF parsing** in `kdbx_kdf_params.{h,c}`:
   - parse dictionary keys `M` (memory bytes), `I` (iterations), `P`
     (parallelism), and `V` (version);
   - distinguish Argon2d from Argon2id;
   - validate salt, non-zero parameters, memory alignment, and supported
     versions `0x10` and `0x13`;
   - add `KDBXKdfParseInvalidArgon2Parameters`.
2. **Argon2 derivation** in `kdbx_parser.{h,c}`:
   - add the Argon2 KDF type and parameter fields;
   - convert KDBX memory bytes to KiB (`M / 1024`) for `argon2_hash()`;
   - dispatch `Argon2_d` or `Argon2_id` with the stored version;
   - report Argon2 errors through the parser error string.
3. **Composite-key derivation** in `kdbx_parser.{h,c}`:
   - add `kdbx_parser_derive_key_from_composite(parser, composite, size,
     cipher_key, hmac_key)`;
   - refactor the existing password path so it hashes the password into the
     same composite and calls the new function;
   - lets KeePassB reuse its existing `buildCompositeKey()` for password,
     key file, and both, instead of reimplementing key-file parsing in C.
4. **Output limit configuration** in `kdbx_parser.c`:
   - make `KDBX_MAX_STREAM_OUTPUT_SIZE` overridable from
     `flippass_build_config.h`;
   - raise it from FlipPass's 2 MiB to a KeePassB limit (default 64 MiB);
   - keep the clear "database exceeds the streaming output limit" error.

If a patch cannot be kept small, the vendor README must say which upstream
file diverges and why.

### 7.5 BB10 Flipper shim

The library was written for Flipper Zero. The shim provides only what the
vendored read path references:

- `furi_assert`: `assert()` in debug builds; compiled out in release.
- `FURI_LOG_T` / `FURI_LOG_E`: debug-build `stderr` logging or no-op; never
  log key material or XML.
- `UNUSED`.
- `furi_record_open(RECORD_STORAGE)` / `furi_record_close`: return/ignore a
  static `Storage` handle.
- `furi_get_tick`, `furi_ms_to_ticks`, `furi_delay_ms`, `furi_thread_yield`:
  monotonic clock and POSIX sleep/yield.
- `memmgr_get_free_heap`, `memmgr_heap_get_max_free_block`: return 0; the only
  consumers are parser diagnostics.
- `furi_hal_random_fill_buf`: `/dev/urandom`; used only by non-vendored vault
  code but provided for completeness.
- `Storage` / `File` / `Stream` / `file_stream_*`: POSIX file descriptors or
  `FILE*` with 64-bit offsets, seek/tell/size/read, plus the small write helpers
  used by the parser's optional trace path.
- Empty GUI headers because `kdbx_includes.h` includes them.

The gzip adapter implements `kdbx_gzip_emit_stream()` with zlib:

- inflate a gzip member with `inflateInit2(..., 15 + 32)`;
- stream output to the parser callback;
- enforce `max_output_size`;
- return the matching `KDBXGzipStatus` on truncation, CRC/size mismatch, or
  allocation failure.

### 7.6 KDBX 4 detection and read-only state

`PwDatabaseV4::load()` keeps the existing composite-key construction. It then
inspects the little-endian version word at offset 8:

- major version 3: existing `readDatabase()` path, no behaviour change;
- major version 4: KDBX 4 path;
- anything else: normal "unsupported file version" error.

`PwDatabaseV4` gets a `_kdbx4ReadOnly` flag set when the KDBX 4 path succeeds.
`PwDatabase` gets `virtual bool isReadOnly() const` (default `false`).
`PwDatabaseFacade::isEditable()` becomes
`!isDemoDatabase() && !db->isReadOnly()`.

Read-only enforcement is doubled:

- QML already gates edit controls on `database.isEditable()`, so the UI hides
  editing for KDBX 4.
- `PwDatabaseFacade::save()` and `PwDatabaseV4::save()` refuse with a clear
  error before writing anything. `changeMasterKey()` does the same.
- The database file is never opened for writing when read-only.

No new read-only banner is required for the milestone; the existing disabled
controls communicate it. A banner can be added later without changing the
loader.

### 7.7 KDF and credentials

`buildCompositeKey()` is already format-correct for KDBX 4:

- password only: `SHA256(SHA256(UTF-8 password))`;
- key file only: `SHA256(keyFileKey)`;
- both: `SHA256(SHA256(UTF-8 password) || keyFileKey)`.

The adapter passes the 32-byte result to
`kdbx_parser_derive_key_from_composite()`. The library performs the KDF over
that composite, then derives:

- cipher key = `SHA256(masterSeed || transformedKey)`;
- HMAC key = `SHA512(masterSeed || transformedKey || 0x01)` (the parser's
  64-byte `hmac_key`; this matches `kdbx_parser_derive_key_from_transformed()`);
- header HMAC key = `SHA512(0xFF * 8 || hmac_key)`;
- block HMAC key = `SHA512(blockIndexLE64 || hmac_key)`.

All intermediate key buffers are cleared after use. The app does not pass the
password string into the library for KDBX 4, so there is one credential path
for both formats.

Argon2 memory is capped before calling the reference implementation. Proposed
limit: 512 MiB. A database requesting more fails with a user-facing
"not enough memory to unlock this database on this device" style error instead
of attempting the allocation. Iterations, lanes, salt, and version are
validated by the patched KDF parser and again by `argon2_hash()`.

### 7.8 Payload, inner header, and protected values

`kdbx_parser_stream_payload()` handles:

- KDBX 4 header SHA-256 and HMAC-SHA-256;
- HMAC block stream verification;
- AES-256-CBC or ChaCha20 payload decryption;
- gzip inflation when the header says gzip.

The callback appends the decompressed payload to a growable buffer capped by
the configured output limit. The buffer starts with the KDBX 4 inner header:

```text
type(1) + length(4, little-endian) + data(length)
type 0 = end (still has a 4-byte zero length)
type 1 = inner random stream id (4-byte little-endian)
type 2 = inner random stream key
type 3 = binary attachment (skipped in this milestone)
```

The adapter parses the header and initializes `KDBXProtectedStream`:

- stream id 3 (ChaCha20): `SHA512(innerKey)`, first 44 bytes as key + nonce;
- stream id 2 (Salsa20): `SHA256(innerKey)`, 32 bytes;
- stream id 0: no protected values.

The XML that follows is parsed by the vendored `xml_parser` through the local
model loader. Every protected `<Value Protected="True">` in document order is
base64-decoded and passed through the stream. Values inside skipped sections
(notably `<History>`) must still advance the stream; otherwise every later
protected value is wrong. The loader keeps a discard path for that case.

### 7.9 XML to library model

The local `kdbx_model_loader` is a reduced, app-owned port of the builder that
lives in FlipPass's open plugin today. It is not the plugin itself: the Flipper
application API, streaming vault, and low-heap machinery are not needed once
the whole XML is in memory.

It builds:

- one `KDBXGroup` per `<Group>`, with name, UUID text, icon id, parent/child
  links, and entry lists;
- one `KDBXEntry` per non-history `<Entry>`, with title, username, password,
  URL, notes, UUID, icon id, auto-type sequence, and custom fields;
- protected custom fields flagged as protected;
- the first top-level `<Group>` as the tree root, matching KeePassB's root
  group semantics.

It skips `<Meta>`, `<DeletedObjects>`, `<Times>`, `<History>` contents,
`<Binary>` attachments, `<CustomData>`, tags, colours, custom-icon UUIDs, and
auto-type associations. Skipped protected values are still consumed from the
stream as described above.

Limits in the loader:

- maximum XML depth 64 (same as FlipPass);
- node/string allocation budget tied to the configured XML cap;
- malformed base64, unknown protected stream ids, unsupported stream
  algorithms, and truncated values are hard errors, not silent drops.

The model tree and its arena are freed immediately after mapping.

### 7.10 Mapping to KeePassB

`Kdbx4Reader` performs the mapping on the UI thread, so all QObjects are
created with the correct affinity and signal wiring.

| Library model | KeePassB model |
|---|---|
| `KDBXGroup.name` | `PwGroupV4::setName()` |
| `KDBXGroup.uuid` (base64 text) | `PwGroupV4::setUuid(PwUuid::fromBase64(...))` |
| `KDBXGroup.icon_id` | `PwGroupV4::setIconId()` (same KeePass icon ids) |
| `KDBXGroup.children` | `PwGroupV4::addSubGroup()` |
| `KDBXGroup.entries` | `PwGroupV4::addEntry()` |
| `KDBXEntry.title` | `PwEntryV4::setTitle()` |
| `KDBXEntry.username` | `PwEntryV4::setUserName()` |
| `KDBXEntry.password` | `PwEntryV4::setPassword()` |
| `KDBXEntry.url` | `PwEntryV4::setUrl()` |
| `KDBXEntry.notes` | `PwEntryV4::setNotes()` |
| `KDBXEntry.uuid` | `PwEntryV4::setUuid(PwUuid::fromBase64(...))` |
| `KDBXEntry.icon_id` | `PwEntryV4::setIconId()` |
| `KDBXEntry.custom_fields` | `PwEntryV4::setExtraField(NULL, key, value, protected)` |

Invalid or missing UUIDs are replaced with `PwUuid::create()` so that later
lookups and QML do not see two empty UUIDs. Missing names and fields become
empty strings, matching the existing model behaviour.

The root `PwGroupV4` gets `setDatabase(this)` and `setParentGroup(NULL)`.
`addSubGroup()`/`addEntry()` establish QObject ownership and parent pointers.

### 7.11 Errors, progress, and cancellation

The parser exposes `kdbx_parser_get_last_error()`. The adapter maps phases:

- unsupported version/cipher/KDF: `dbLoadError` with a format-specific message
  and the parser text;
- wrong password/key, bad HMAC block, bad padding: `invalidPasswordOrKey()`;
- XML/protected-value/model errors: `dbLoadError` with a parsing message;
- allocation/output-limit/Argon2-memory failures: `dbLoadError` with a
  resource message.

Progress phases reuse the existing `ProgressObserver` bounds:

- composite key: 0%;
- KDF (Argon2/AES): key-transform bounds; the AES callback reports granular
  progress, Argon2 reports stage start/end because its reference API has no
  progress callback;
- payload verify/decrypt: decryption bounds;
- inner header/XML/model/build/map: XML-parsing bounds.

The existing synchronous unlock is retained. Argon2 may block the UI for
roughly a second on a fast host and longer on device; making unlock fully
asynchronous is a follow-up, not a correctness issue for the first milestone.

Parser state, composite key, decrypted XML, the protected-stream key, and the
model tree are cleared on every success and failure path.

## 8. Feature coverage

### Loaded in this milestone

- KDBX 4.0 and 4.1 outer container.
- AES-KDF, Argon2d, Argon2id.
- AES-256-CBC, ChaCha20.
- None and gzip compression.
- Password / key file / both.
- Group tree, names, UUIDs, icons.
- Entry standard fields, UUID, icon, custom fields (including protected).
- Entry auto-type default sequence is read into the library model but not
  mapped into `PwEntryV4` in this milestone.

### Present in KDBX 4 but not loaded yet

- Entry/group timestamps, expiry, usage counts, location-changed time.
- Entry history.
- Attachments and inner-header binary pool.
- Tags, foreground/background colours, override URL.
- Custom icons and custom-icon UUIDs.
- Auto-type associations and enabled/obfuscation flags.
- Group notes, group auto-type/search settings, expanded state.
- Meta: database name/description, memory-protection flags, recycle-bin
  state, history limits, default username.
- Deleted objects.
- Custom data.

Because the database is read-only, the app cannot accidentally write a file
with these fields missing. The UI may show empty extras/history/attachments
tabs; that is expected and must not be treated as data loss.

## 9. Licensing and distribution

- Vendored FlipPass `kdbx/` code is GPL-3.0. The combined KeePassB binary is
  therefore distributed under GPL-3.0. The repository already ships source, and
  the vendor directory must include the GPL-3.0 text and upstream notice.
- Vendored Argon2 is CC0-1.0 / Apache-2.0. Include the upstream licence text.
- KeePassB's own MIT-licensed files stay MIT; the top-level distribution terms
  need a short note pointing at the GPL-3.0 vendor component.
- No secrets or user database contents are added to the repository. Test
  fixtures use throwaway passwords and fake data.

## 10. Verification

### Host-level

Add a small host-only test target or script that compiles the vendored parser
and platform shim with the system C compiler and zlib, using
`tests/data/kdbx4-argon2id.kdbx` (password `testpass`, group `Internet`, entry
`Example`, user `alice`, password `s3cret!`, URL `https://example.com`, notes
`hello notes`).

Checks:

- correct password opens the file;
- expected plaintext and decoded protected password appear;
- wrong password fails at the block HMAC with a clean error;
- Argon2 memory/iteration/version validation rejects bad parameters;
- KDBX 4.1 and AES-KDF variants open if fixtures are added;
- a KDBX 4 key-file fixture opens when key-file support lands.

The existing `/tmp/opencode/kdbx-host` spike is the reference for this
harness; the committed version must not depend on `/tmp`.

### BB10 build

- `bb10-build /src` produces `build/cmake/arm/o.le-v7-g/KeePassB` and
  `build/org.KeepPassB.bar`.
- Compile-only build catches C/C++ and toolchain issues.

### Manual/device

- Open the KDBX 4 fixture and browse groups/entries.
- Copy a password and verify it matches.
- Verify edit/delete/save controls are disabled.
- Try save/change-master-key entry points if any remain reachable; verify a
  clear refusal and no file write.
- Open `assets/demo.kdbx` (KDBX 3.1) and verify editing and saving still work.
- Open a wrong-password KDBX 4 file and verify a clean error, no crash, and no
  stale unlocked state.
- Open a large database above the output limit and verify a clean error.

### Acceptance criteria

- A KDBX 4 Argon2id/AES256/gzip database opens and shows its groups/entries.
- Protected values decode correctly.
- Wrong credentials fail cleanly.
- KDBX 3.1 regression tests pass.
- KDBX 4 is read-only in both UI and save paths.
- The BB10 bar builds.
- No sensitive material appears in logs.

## 11. Risks and open decisions

| Risk / decision | Impact | Mitigation |
|---|---|---|
| Argon2 memory on device (host spike: ~67 MB peak, ~0.9 s) | Out-of-memory or frozen UI on low-RAM devices | Cap at 512 MiB, report OOM clearly, measure on device, add background unlock later |
| Parser output cap was 2 MiB for Flipper | Normal KeePass databases fail | Raise to 64 MiB by default, make it configurable, test a large file |
| Library model is thinner than KeePassB | Empty extras/history/attachments UI | Read-only guarantee, explicit feature matrix, grow the library model next |
| GPL-3.0 vendoring | Combined work licence changes | Accepted; ship licences and source |
| Path-based parser reopens the file | TOCTOU / extra I/O | Accepted for milestone; in-memory stream is a future library addition |
| Synchronous Argon2 | UI freeze for a few seconds | Accepted for milestone; async unlock follow-up |
| C/C++ shim correctness on BB10 | Build or runtime failures | Keep shim minimal, host smoke test, compile-only BB10 build, device test |
| App-owned XML builder diverges from FlipPass plugin | Wrong protected-value order or missed tags | Port only the read subset, add fixtures, test protected values after history sections |
| `kdbx_data.h` needs `kdbx_vault.h` types | Wider vendoring than expected | Vendor the header only; do not vendor the vault implementation |

Nothing in this milestone requires a product decision beyond the choices above.
The 64 MiB XML cap, 512 MiB Argon2 cap, and synchronous unlock are engineering
calls recorded here; they can be changed without altering the architecture.

## 12. Incremental path to full parity

1. **This milestone:** KDBX 4 read-only container, standard fields, custom
   fields, read-only enforcement.
2. **Model growth:** add times, history, attachments, tags, colours, custom
   icons, auto-type, group notes, and Meta to the library model; map them into
   KeePassB. The adapter gains fields; the parser does not change.
3. **KDBX 3.1 in the library:** add 3.1 header/KDF/Salsa20 support so one
   library path serves both formats, then delete the app's crypto/parser
   duplication.
4. **KDBX 4 writer:** add header writing, block HMAC generation, inner-header
   writing, compression, and protected-value encoding to the library; replace
   `PwDatabaseV4::save()` with it.
5. **Operational polish:** asynchronous unlock, in-memory stream input,
   progress for Argon2, and read-only UI messaging.

Each step keeps the previous format working and moves more KeePass knowledge
into the vendored library, which is the stated long-term goal.
