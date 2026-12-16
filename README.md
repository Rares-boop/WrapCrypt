# wrapcrypt

A small C library over OpenSSL 1.1.1 for authenticated file encryption and key management.

> **Status:** v1.0 in progress. The API may still change before the first release.

## Features

- **File encryption engine**: AES in CTR, CBC, CFB, OFB or PCBC mode with encrypt-then-MAC
  (HMAC-SHA256/384/512 over the header and the ciphertext). Keys are derived with HKDF from a
  key, or with PBKDF2 from a password. The tag is checked before the last block is decrypted,
  so there is no padding oracle.
- **Key storage**: RSA and EC (P-256, P-384, P-521) keypairs saved as encrypted PKCS#8,
  with named keys, atomic writes and no overwriting of existing keys.
- **Hashing and KDFs**: SHA-2 hashes, HMAC, HKDF (RFC 5869) and PBKDF2 (RFC 8018).
- **Consistent errors**: every function returns `WCR_OK` (0) or a negative `wcr_err` code.
  `wcr_strerror` turns the code into a message.

## Example

```c
#include <wrapcrypt/engine.h>

unsigned char key[32];   /* 16, 24 or 32 bytes from a secure source */
wcr_file_opts opts;
int rc;

wcr_file_opts_init(&opts);
opts.mode = WCR_MODE_CTR;

rc = wcr_encrypt_file(&opts, key, sizeof(key), "report.pdf", "report.pdf.wcr");
if (rc < 0) {
    fprintf(stderr, "encrypt: %s\n", wcr_strerror(rc));
}

rc = wcr_decrypt_file(key, sizeof(key), "report.pdf.wcr", "report_copy.pdf");
if (rc == WCR_ERR_AUTH) {
    /* wrong key or the file was modified: nothing was written */
}
```

## Building

Windows, Visual Studio:

1. Put an OpenSSL 1.1.1 build in `third_party/openssl111l-build/` (folders `include`, `lib`, `bin`),
   or set the `OPENSSL_DIR` environment variable to an existing installation.
2. Open `WrapCrypt/WrapCrypt.sln` and build. The OpenSSL DLL is copied next to the executable.

`third_party/` is not tracked by git.

## Tests

The test executable covers every module: known-answer vectors (NIST for SHA-2, RFC 4231 for
HMAC, RFC 5869 for HKDF, RFC 6070 for PBKDF2), engine round trips for all modes and sizes
around the block and chunk boundaries, every single-bit flip and every truncation of an
encrypted file, and the error code of each failure path.

## Known limitations

- Requires OpenSSL 1.1.1, which is no longer supported upstream.
- On Windows, paths are passed to the ANSI file APIs, so paths with non-ASCII characters
  may fail with `WCR_ERR_IO`.
- `legacy/` contains older code (DES) kept for compatibility only. Do not use it in new code.