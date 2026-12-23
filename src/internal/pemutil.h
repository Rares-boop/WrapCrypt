#ifndef WRAPCRYPT_INTERNAL_PEMUTIL_H
#define WRAPCRYPT_INTERNAL_PEMUTIL_H

/* Internal to wrapcrypt: not installed, not part of the public API. */

#include <stdio.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

/* PEM_read_* silently truncates longer passwords, so they are rejected on save. */
#define WCR_PEM_PASSWORD_MAX PEM_BUFSIZE

/*
 * Never pass a FILE* to OpenSSL from this library. On Windows, OpenSSL then calls
 * back into the program through OPENSSL_Applink, and a program that does not compile
 * applink.c is terminated. Everything goes through memory BIOs instead.
 */

 /*
  * Reads the rest of f into a new memory BIO; the caller frees it with BIO_free.
  * Key files are small: more than 64 KiB gives WCR_ERR_FORMAT.
  * Returns WCR_OK, WCR_ERR_ARGS, WCR_ERR_FORMAT, WCR_ERR_MEMORY or WCR_ERR_IO.
  */
int wcr_bio_from_file(FILE* f, BIO** out);

/* Writes the contents of a memory BIO to f. Returns WCR_OK, WCR_ERR_ARGS or WCR_ERR_IO. */
int wcr_bio_to_file(BIO* bio, FILE* f);

/*
 * Writes pkey to f as encrypted PKCS#8: AES-256-CBC, key derived with
 * PBKDF2-HMAC-SHA256, 600000 iterations, random 16-byte salt.
 * Readable with PEM_read_*PrivateKey (the parameters are stored in the file).
 * Returns WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_CRYPTO or WCR_ERR_IO.
 */
int wcr_write_private_pem(FILE* f, EVP_PKEY* pkey, const char* password);

#endif /* WRAPCRYPT_INTERNAL_PEMUTIL_H */
