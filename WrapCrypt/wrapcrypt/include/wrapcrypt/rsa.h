#ifndef WRAPCRYPT_RSA_H
#define WRAPCRYPT_RSA_H

#include <stddef.h>
#include <openssl/rsa.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

/* Suffixes of the key files: dir/<name>.rsa.priv.pem and dir/<name>.rsa.pub.pem */
#define WCR_RSA_PRIV_SUFFIX ".rsa.priv.pem"
#define WCR_RSA_PUB_SUFFIX  ".rsa.pub.pem"

/* Accepted key sizes, in bits, for generation and for keys loaded from disk. */
#define WCR_RSA_MIN_BITS   3072
#define WCR_RSA_MAX_BITS   16384

#ifdef __cplusplus
extern "C" {
#endif

	/*
	 * name selects the key inside dir: letters, digits, '-', '_', '.', not starting
	 * with '.', at most 64 characters.
	 */

	 /*
	  * Loads the RSA keypair name from dir.
	  * password is only read, never modified or freed.
	  * Returns WCR_OK, WCR_ERR_NOT_FOUND (no such key), WCR_ERR_AUTH (wrong password
	  * or corrupt key file), WCR_ERR_FORMAT (key smaller than WCR_RSA_MIN_BITS) or another wcr_err.
	  * On success the caller owns *out and frees it with wcr_rsa_free.
	  */
	WCR_MUST_CHECK int wcr_rsa_load(const char* dir, const char* name,
		const char* password, RSA** out);

	/*
	 * Generates a new RSA keypair of bits (WCR_RSA_MIN_BITS..WCR_RSA_MAX_BITS) and saves
	 * it in dir as name; the private key as encrypted PKCS#8 with password (must not be
	 * empty). Refuses to overwrite an existing key (WCR_ERR_EXISTS). password is only read.
	 * On success the caller owns *out and frees it with wcr_rsa_free.
	 */
	WCR_MUST_CHECK int wcr_rsa_create(const char* dir, const char* name,
		const char* password, int bits, RSA** out);

	/* TODO (v1.0): the functions below are declared but not implemented yet. */

	/* Encrypts a short secret (e.g. an AES key) with the public key, RSA-OAEP.
	in_len max: wcr_rsa_size(key) - 42. out must hold wcr_rsa_size(key) bytes. */
	WCR_MUST_CHECK int wcr_rsa_encrypt(RSA* key, const unsigned char* in, size_t in_len,
		unsigned char* out, size_t* out_len);

	/* Decrypts with the private key. out must hold wcr_rsa_size(key) bytes. */
	WCR_MUST_CHECK int wcr_rsa_decrypt(RSA* key, const unsigned char* in, size_t in_len,
		unsigned char* out, size_t* out_len);

	/* Signs data (hashed internally with alg) with the private key. */
	WCR_MUST_CHECK int wcr_rsa_sign(RSA* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, unsigned char* sig, size_t* sig_len);

	/* Verifies a signature. Returns WCR_OK or WCR_ERR_AUTH. */
	WCR_MUST_CHECK int wcr_rsa_verify(RSA* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, const unsigned char* sig, size_t sig_len);

	/* Size in bytes of the modulus: the length of a ciphertext or a signature. */
	size_t wcr_rsa_size(const RSA* key);

	/* Frees a key from wcr_rsa_load or wcr_rsa_create and sets *key to NULL. NULL is ignored. */
	void wcr_rsa_free(RSA** key);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_RSA_H */
