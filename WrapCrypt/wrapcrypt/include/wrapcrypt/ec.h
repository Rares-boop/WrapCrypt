#ifndef WRAPCRYPT_EC_H
#define WRAPCRYPT_EC_H

#include <openssl/ec.h>
#include <wrapcrypt/common.h>

/* Suffixes of the key files: dir/<name>.priv.pem and dir/<name>.pub.pem */
#define WCR_EC_PRIV_SUFFIX  ".ec.priv.pem"
#define WCR_EC_PUB_SUFFIX   ".ec.pub.pem"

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

	/* Frees a key and sets *key to NULL. NULL is ignored. */
	void wcr_ec_free(EC_KEY** key);

	size_t wcr_ec_size(const EC_KEY* key);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_EC_H */
