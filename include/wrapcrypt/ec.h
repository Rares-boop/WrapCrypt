/**
 * @file ec.h
 * @brief EC keys: on disk, in memory, public key export and import.
 */

#ifndef WRAPCRYPT_EC_H
#define WRAPCRYPT_EC_H

#include <openssl/ec.h>
#include <wrapcrypt/common.h>

 /* Suffixes of the key files: dir/<name>.ec.priv.pem and dir/<name>.ec.pub.pem */
#define WCR_EC_PRIV_SUFFIX  ".ec.priv.pem"
#define WCR_EC_PUB_SUFFIX   ".ec.pub.pem"

/* Longest encoded public key: uncompressed P-521 point (65 for P-256, 97 for P-384). */
#define WCR_EC_PUBLIC_MAX_LEN 133

#ifdef __cplusplus
extern "C" {
#endif

	/*
	 * Curves are selected by OpenSSL nid. Allowed: NID_X9_62_prime256v1 (P-256),
	 * NID_secp384r1 (P-384) and NID_secp521r1 (P-521).
	 *
	 * Use one key per role (e.g. "sign", "dh"): never use the same key for both
	 * signatures and key agreement.
	 */

	 /**
	  * @brief Loads an EC keypair saved with wcr_ec_create().
	  *
	  * @param dir      Folder with the key files.
	  * @param name     Key name inside @p dir: letters, digits, '-', '_', '.', not
	  *                 starting with '.', at most 64 characters.
	  * @param password Password of the private key; only read, never modified.
	  * @param out      Receives the key; free it with wcr_ec_free().
	  *                 Set to NULL on error.
	  *
	  * @return WCR_OK on success,
	  *         WCR_ERR_NOT_FOUND if there is no such key,
	  *         WCR_ERR_AUTH on a wrong password or a corrupt key file,
	  *         WCR_ERR_FORMAT if the curve is not allowed or the key is invalid,
	  *         WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_IO.
	  */
	WCR_API WCR_MUST_CHECK int wcr_ec_load(const char* dir, const char* name,
		const char* password, EC_KEY** out);

	/**
	 * @brief Generates an EC keypair and saves it in a folder.
	 *
	 * Writes dir/<name>.ec.priv.pem and dir/<name>.ec.pub.pem. The private key is
	 * encrypted PKCS#8: AES-256-CBC, key derived with PBKDF2-HMAC-SHA256 and 600000
	 * iterations. An existing key is never overwritten.
	 *
	 * @param dir      Folder for the key files; created if missing.
	 * @param name     Key name, same rules as in wcr_ec_load().
	 * @param password Protects the private key: 1 to 1024 bytes; only read.
	 * @param nid      One of the allowed curves.
	 * @param out      Receives the key; free it with wcr_ec_free().
	 *                 Set to NULL on error.
	 *
	 * @return WCR_OK on success,
	 *         WCR_ERR_EXISTS if a key with this name already exists,
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_IO or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ec_create(const char* dir, const char* name,
		const char* password, int nid, EC_KEY** out);

	/**
	 * @brief Generates an EC keypair in memory only, e.g. an ephemeral ECDH key.
	 *
	 * @param nid One of the allowed curves.
	 * @param out Receives the key; free it with wcr_ec_free(). Set to NULL on error.
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ec_generate(int nid, EC_KEY** out);

	/**
	 * @brief Encodes the public key as bytes, e.g. to send it to the other party.
	 *
	 * Format: uncompressed point, 04 || x || y.
	 *
	 * @param key     EC key (public or private); only the public part is written.
	 * @param out     Output buffer; WCR_EC_PUBLIC_MAX_LEN bytes fit any curve.
	 * @param out_len In: capacity of @p out. Out: number of bytes written.
	 * @return WCR_OK, WCR_ERR_ARGS (bad arguments or too small buffer)
	 *         or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ec_export_public(const EC_KEY* key,
		unsigned char* out, size_t* out_len);

	/**
	 * @brief Decodes and validates a public key made by wcr_ec_export_public().
	 *
	 * Rejects points that are not on the curve. This does not prove who sent
	 * the key: authenticate it separately, e.g. with a signature.
	 *
	 * @param nid    Curve both parties agreed on; one of the allowed curves.
	 * @param in     Encoded public key.
	 * @param in_len Length of @p in in bytes.
	 * @param out    Receives a public-only key; free it with wcr_ec_free().
	 *               Set to NULL on error.
	 * @return WCR_OK, WCR_ERR_FORMAT (malformed or invalid point),
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ec_import_public(int nid,
		const unsigned char* in, size_t in_len, EC_KEY** out);

	/**
	 * @brief Frees a key and sets *@p key to NULL.
	 * @param key Address of the key pointer. NULL or *key == NULL is ignored.
	 */
	WCR_API void wcr_ec_free(EC_KEY** key);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_EC_H */
