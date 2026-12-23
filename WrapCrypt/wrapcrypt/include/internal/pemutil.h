#ifndef WRAPCRYPT_INTERNAL_PEMUTIL_H
#define WRAPCRYPT_INTERNAL_PEMUTIL_H

/* Internal to wrapcrypt: not installed, not part of the public API. */

#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

/* PEM_read_* silently truncates longer passwords, so they are rejected on save. */
#define WCR_PEM_PASSWORD_MAX PEM_BUFSIZE

/*
 * Writes pkey to f as encrypted PKCS#8: AES-256-CBC, key derived with
 * PBKDF2-HMAC-SHA256, 600000 iterations, random 16-byte salt.
 * Readable with PEM_read_*PrivateKey (the parameters are stored in the file).
 * Returns WCR_OK, WCR_ERR_ARGS or WCR_ERR_CRYPTO.
 */
int wcr_write_private_pem(FILE* f, EVP_PKEY* pkey, const char* password);

#endif /* WRAPCRYPT_INTERNAL_PEMUTIL_H */
