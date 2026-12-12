# KDBX 4 host test fixtures

Both databases were created for the read-only KDBX 4 support tests. They are
never modified by the test suite.

Common contents:

- Password: `testpass`
- Root group: `Root`
- Child group: `Internet`
- Entry: `Example` / username `alice` / password `s3cret!`
- URL: `https://example.com`
- Notes: `hello notes`

## Files

| File | KDF | Cipher | Compression | SHA-256 |
| --- | --- | --- | --- | --- |
| `kdbx4-argon2id.kdbx` | Argon2id | AES-256 | gzip | `d7b172a50bf7093f8b7df5cb0a073d9e3b818a9ddf3fc85493bb6dfb13da9c6b` |
| `kdbx4-aes.kdbx` | AES-KDF | AES-256 | gzip | `8630fb381192174074b058795b10cb66e7554779472c6b9158e181cc4ed10117` |

`tests/host/test_open_fixture.c` opens each file through the full library path:
header parse, header SHA-256/HMAC verification, key derivation, payload
decryption/decompression, inner header, protected stream, and XML model load.
It also checks that a wrong password fails the header HMAC.
