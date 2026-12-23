/**
 * @file rsa.h
 * @brief RSA keys on disk, RSA-OAEP encryption and RSA-PSS signatures.
 */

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

	/**
	 * @brief Loads an RSA keypair saved with wcr_rsa_create().
	 *
	 * @param dir      Folder with the key files.
	 * @param name     Key name inside @p dir: letters, digits, '-', '_', '.', not
	 *                 starting with '.', at most 64 characters.
	 * @param password Password of the private key; only read, never modified.
	 * @param out      Receives the key; free it with wcr_rsa_free().
	 *                 Set to NULL on error.
	 *
	 * @return WCR_OK on success,
	 *         WCR_ERR_NOT_FOUND if there is no such key,
	 *         WCR_ERR_AUTH on a wrong password or a corrupt key file,
	 *         WCR_ERR_FORMAT if the key is smaller than WCR_RSA_MIN_BITS,
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_IO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_rsa_load(const char* dir, const char* name,
		const char* password, RSA** out);

	/**
	 * @brief Generates an RSA keypair and saves it in a folder.
	 *
	 * Writes dir/<name>.rsa.priv.pem and dir/<name>.rsa.pub.pem. The private key is
	 * encrypted PKCS#8: AES-256-CBC, key derived with PBKDF2-HMAC-SHA256 and 600000
	 * iterations. An existing key is never overwritten.
	 *
	 * @param dir      Folder for the key files; created if missing.
	 * @param name     Key name, same rules as in wcr_rsa_load().
	 * @param password Protects the private key: 1 to 1024 bytes; only read.
	 * @param bits     Key size, WCR_RSA_MIN_BITS to WCR_RSA_MAX_BITS.
	 * @param out      Receives the key; free it with wcr_rsa_free().
	 *                 Set to NULL on error.
	 *
	 * @return WCR_OK on success,
	 *         WCR_ERR_EXISTS if a key with this name already exists,
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_IO or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_rsa_create(const char* dir, const char* name,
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
	WCR_API WCR_MUST_CHECK int wcr_rsa_encrypt(RSA* key, const unsigned char* in, size_t in_len,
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
	WCR_API WCR_MUST_CHECK int wcr_rsa_decrypt(RSA* key, const unsigned char* in, size_t in_len,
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
	WCR_API WCR_MUST_CHECK int wcr_rsa_sign(RSA* key, wcr_hash_alg alg, const unsigned char* data,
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
	WCR_API WCR_MUST_CHECK int wcr_rsa_verify(RSA* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, const unsigned char* sig, size_t sig_len);

	/**
	 * @brief Returns the RSA modulus size in bytes.
	 *
	 * This is the length of a signature or ciphertext produced with @p key.
	 *
	 * @param key RSA key (public or private).
	 * @return Modulus size in bytes, or 0 if @p key is NULL or empty.
	 */
	WCR_API size_t wcr_rsa_size(const RSA* key);

	/**
	 * @brief Frees a key and sets *@p key to NULL.
	 * @param key Address of the key pointer. NULL or *key == NULL is ignored.
	 */
	WCR_API void wcr_rsa_free(RSA** key);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_RSA_H */
