# wrapcrypt

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

A small C library that wraps OpenSSL's libcrypto behind a safer API: authenticated
file encryption, password-protected keys on disk, signatures and key agreement.
Operations return an error code, secrets are wiped from memory, and an encrypted or
decrypted file appears only when the whole operation succeeded.

> [!WARNING]
> This is a learning and portfolio project, written with major AI assistance. It has not been
> audited by a human expert: do not use it to protect data that matters.

## Features

| Header | What it does |
|---|---|
| `engine.h` | File encryption with a key or a password: AES-256 in CTR, CBC, CFB, OFB or PCBC mode, always encrypt-then-MAC (HMAC-SHA-256/384/512) |
| `rsa.h` | RSA keys on disk, RSA-OAEP (SHA-256) encryption, RSA-PSS signatures |
| `ec.h` | EC keys (P-256, P-384, P-521) on disk or in memory, public key export and import |
| `ecdsa.h` | ECDSA signatures |
| `ecdh.h` | ECDH key agreement; returns a key derived with HKDF, never the raw secret |
| `masterkey.h` | AES master key stored under a password (PBKDF2 + AES Key Wrap) |
| `hash.h`, `kdf.h` | MD5, SHA-1, SHA-2 and HMAC for buffers and files; HKDF and PBKDF2 |
| `legacy/` | Unauthenticated AES and DES file functions and DSA signatures, for old data only |

## Example

```c
#include <stdio.h>
#include <wrapcrypt/engine.h>

int main(void) {
	int rc = wcr_encrypt_file_password(NULL, "correct horse battery", "report.pdf", "report.wcr");
	if (rc < 0) {
		fprintf(stderr, "encrypt: %s\n", wcr_strerror(rc));
		return 1;
	}

	rc = wcr_decrypt_file_password("correct horse battery", "report.wcr", "report-copy.pdf");
	if (rc < 0) {
		fprintf(stderr, "decrypt: %s\n", wcr_strerror(rc));   /* e.g. wrong password */
		return 1;
	}
	return 0;
}
```

`NULL` options mean AES-256-CTR, HMAC-SHA-256 and 600000 PBKDF2 iterations.

## Design

- **Encrypt-then-MAC.** The tag covers the header and the ciphertext and is compared in
  constant time before padding is checked. Encryption and MAC keys are derived from the
  given key with HKDF and a random salt per file. The format is documented in
  [`src/internal/engine_int.h`](src/internal/engine_int.h).
- **No partial output.** The engine writes to `<output>.tmp`, flushes it to disk and renames
  it only if everything succeeded, including the tag check.
- **Errors.** `0` is success, negative values are errors (`wcr_err` in `common.h`).
  An invalid signature, a wrong password and a modified file all give `WCR_ERR_AUTH`.
- **Private keys on disk** are PKCS#8, AES-256-CBC, PBKDF2-HMAC-SHA-256 with 600000 iterations.

## Building

Requires CMake 3.16+, a C11 compiler and OpenSSL 1.1.1. The code uses the 1.1.1 API; it also
builds and passes its tests with OpenSSL 3, which marks parts of that API as deprecated.

Linux and macOS:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

On macOS add `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`.

Windows (Visual Studio):

```bat
cmake -S . -B build-x64 -A x64
cmake --build build-x64 --config Release
ctest --test-dir build-x64 -C Release --output-on-failure
```

Use `-A Win32` for 32-bit. OpenSSL is expected in `third_party/openssl/x64` and
`third_party/openssl/win32`, or wherever `-DOPENSSL_ROOT_DIR` points. To build it from the
1.1.1w sources, run in the matching Native Tools prompt (`VC-WIN32` for 32-bit):

```bat
perl Configure VC-WIN64A --prefix=C:\path\to\wrapcrypt\third_party\openssl\x64
nmake
nmake install_sw
```

`-DBUILD_SHARED_LIBS=OFF` builds a static library. `WrapCrypt.slnx` builds the tests directly
in Visual Studio.

## Using the Windows release

The zip contains `bin` (`wrapcrypt.dll` and the OpenSSL DLL it needs), `lib`, `include`, and the
OpenSSL headers and import library in `openssl`. Add both include folders, link
`wrapcrypt.lib` and `libcrypto.lib`, define `WCR_SHARED`, and keep the two DLLs next to
your program.

## Tests

More than 500 checks: known-answer tests (NIST SP 800-38A for the AES modes, RFC vectors),
cross-checks against OpenSSL in both directions, tampered and truncated input, and error
codes. CI runs them on Windows, Linux and macOS, and on Linux also under
AddressSanitizer and UndefinedBehaviorSanitizer.

## Limitations

- OpenSSL 1.1.1 no longer receives public security fixes; 1.1.1w is the last public release.
- During decryption, unverified plaintext exists in the `.tmp` file until the tag is checked.
  It is deleted if the check fails.
- On Windows, paths use the system code page, not UTF-8.
- ECDH does not authenticate the other party. Sign the exchanged public keys.
- Public functions take OpenSSL types (`RSA*`, `EC_KEY*`), so programs must use the same
  libcrypto as wrapcrypt.

## AI assistance

This project was built with major assistance from Claude (Opus 5.5 and Opus 5.6):

- **Written by me, with AI guidance and review:** the library code (engine, RSA, EC, ECDSA,
  ECDH, hash, KDF, master key and legacy modules) and the design decisions.
- **Generated by AI:** the test suite, the file system and PEM helpers (`fsutil.c`,
  `pemutil.c`), the CMake and CI configuration, most API comments and this README.

The tests were written by the same AI that reviewed the code, so on their own they are not an
independent check. The known-answer vectors (NIST, RFC) and the cross-checks against OpenSSL
come from outside sources.

## License

MIT, see [LICENSE](LICENSE).

The Windows release includes OpenSSL 1.1.1w, under its own license
([LICENSE-OpenSSL](LICENSE-OpenSSL)). This product includes software developed by the OpenSSL
Project for use in the OpenSSL Toolkit (http://www.openssl.org/). This product includes
cryptographic software written by Eric Young (eay@cryptsoft.com).