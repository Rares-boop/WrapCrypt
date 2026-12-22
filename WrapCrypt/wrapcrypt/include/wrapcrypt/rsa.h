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

	/**
	 * @brief Encrypts a short secret (e.g. an AES key) with RSA-OAEP.
	 *
	 * Uses SHA-256 for both OAEP and MGF1.
	 *
	 * @param key     RSA key; a public-only key is enough.
	 * @param in      Data to encrypt.
	 * @param in_len  Length of @p in; at most wcr_rsa_size(@p key) - 66.
	 * @param out     Output buffer for the ciphertext.
	 * @param out_len In: capacity of @p out, at least wcr_rsa_size(@p key).
	 *                Out: number of bytes written.
	 *
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 *         On failure after argument checks, @p out is wiped and *@p out_len is 0.
	 */
	WCR_MUST_CHECK int wcr_rsa_encrypt(RSA* key, const unsigned char* in, size_t in_len,
		unsigned char* out, size_t* out_len);

	/**
	 * @brief Decrypts a ciphertext made by wcr_rsa_encrypt().
	 *
	 * @param key     RSA private key.
	 * @param in      Ciphertext.
	 * @param in_len  Length of @p in; must equal wcr_rsa_size(@p key).
	 * @param out     Output buffer for the plaintext.
	 * @param out_len In: capacity of @p out, at least wcr_rsa_size(@p key), even
	 *                though the plaintext is shorter. Out: number of bytes written.
	 *
	 * @return WCR_OK on success,
	 *         WCR_ERR_AUTH on a wrong key or a modified or wrong-length ciphertext,
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 *         If decryption fails, @p out is wiped and *@p out_len is 0.
	 */
	WCR_MUST_CHECK int wcr_rsa_decrypt(RSA* key, const unsigned char* in, size_t in_len,
		unsigned char* out, size_t* out_len);

	/**
	 * @brief Signs a precomputed hash with RSA-PSS.
	 *
	 * Uses PSS padding with MGF1 and salt length equal to the digest length.
	 *
	 * @param key     RSA private key.
	 * @param alg     Hash algorithm used to compute @p data.
	 * @param data    The hash to sign.
	 * @param len     Length of @p data; must equal wcr_hash_size(@p alg).
	 * @param sig     Output buffer for the signature.
	 * @param sig_len In: capacity of @p sig, at least wcr_rsa_size(@p key).
	 *                Out: number of bytes written.
	 *
	 * @return WCR_OK on success,
	 *         WCR_ERR_ARGS on bad arguments or a too small buffer,
	 *         WCR_ERR_MEMORY or WCR_ERR_CRYPTO on failure (e.g. public-only key).
	 *         On failure after argument checks, @p sig is wiped and *@p sig_len is 0.
	 * @warning MD5 and SHA-1 are accepted for compatibility only. Both are broken
	 *          for collisions; use SHA-256 or stronger for new signatures.
	 */
	WCR_MUST_CHECK int wcr_rsa_sign(RSA* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, unsigned char* sig, size_t* sig_len);

	/**
	 * @brief Verifies an RSA-PSS signature over a precomputed hash.
	 *
	 * Uses PSS padding with MGF1 and salt length equal to the digest length,
	 * matching wcr_rsa_sign().
	 *
	 * @param key     RSA key; a public-only key is enough.
	 * @param alg     Hash algorithm used to compute @p data.
	 * @param data    The hash that was signed.
	 * @param len     Length of @p data; must equal wcr_hash_size(@p alg).
	 * @param sig     Signature to check.
	 * @param sig_len Length of @p sig in bytes.
	 *
	 * @return WCR_OK if the signature is valid,
	 *         WCR_ERR_AUTH if it is invalid or has the wrong length,
	 *         WCR_ERR_ARGS on bad arguments,
	 *         WCR_ERR_MEMORY or WCR_ERR_CRYPTO on internal failure.
	 */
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
