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
	 * Allowed curves (nid): NID_X9_62_prime256v1 (P-256), NID_secp384r1 (P-384),
	 * NID_secp521r1 (P-521).
	 * name selects the key inside dir: letters, digits, '-', '_', '.', not starting
	 * with '.', at most 64 characters. Use one name per role (e.g. "sign", "dh"):
	 * never use the same key for both signatures and key agreement.
	 */

	 /*
	  * Loads the EC keypair name from dir.
	  * password is only read, never modified or freed.
	  * Returns WCR_OK, WCR_ERR_NOT_FOUND (no such key), WCR_ERR_AUTH (wrong password
	  * or corrupt key file), WCR_ERR_FORMAT (curve not allowed or invalid key)
	  * or another wcr_err.
	  * On success the caller owns *out and frees it with wcr_ec_free.
	  */
	WCR_MUST_CHECK int wcr_ec_load(const char* dir, const char* name,
		const char* password, EC_KEY** out);

	/*
	 * Generates a new EC keypair on curve nid and saves it in dir as name; the private
	 * key as encrypted PKCS#8. Refuses to overwrite an existing key (WCR_ERR_EXISTS).
	 * password is only read.
	 * On success the caller owns *out and frees it with wcr_ec_free.
	 */
	WCR_MUST_CHECK int wcr_ec_create(const char* dir, const char* name,
		const char* password, int nid, EC_KEY** out);

	/*
	 * Generates an EC keypair on curve nid in memory only (e.g. an ephemeral ECDH key).
	 * On success the caller owns *out and frees it with wcr_ec_free.
	 */
	WCR_MUST_CHECK int wcr_ec_generate(int nid, EC_KEY** out);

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
	WCR_MUST_CHECK int wcr_ec_export_public(const EC_KEY* key,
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
	WCR_MUST_CHECK int wcr_ec_import_public(int nid,
		const unsigned char* in, size_t in_len, EC_KEY** out);

	/* Frees a key and sets *key to NULL. NULL is ignored. */
	void wcr_ec_free(EC_KEY** key);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_EC_H */
