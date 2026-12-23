#ifndef WRAPCRYPT_LEGACY_DSA_H
#define WRAPCRYPT_LEGACY_DSA_H

#include <stddef.h>
#include <openssl/dsa.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 * @brief Returns the maximum size of a DSA signature made with @p key.
	 *
	 * Signatures are DER encoded, so the actual length varies.
	 *
	 * @param key DSA key (public or private).
	 * @return Maximum signature size in bytes, or 0 if @p key is NULL or empty.
	 */
	WCR_API size_t wcr_dsa_size(const DSA* key);

	/**
	 * @brief Signs a precomputed hash with DSA.
	 *
	 * @param key     DSA private key.
	 * @param alg     Hash algorithm used to compute @p data.
	 * @param data    The hash to sign.
	 * @param len     Length of @p data; must equal wcr_hash_size(@p alg).
	 * @param sig     Output buffer for the DER signature.
	 * @param sig_len In: capacity of @p sig, at least wcr_dsa_size(@p key).
	 *                Out: number of bytes written.
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 *         On failure after the argument checks, @p sig is wiped and
	 *         *@p sig_len is 0.
	 */
	WCR_API WCR_MUST_CHECK int wcr_dsa_sign(DSA* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, unsigned char* sig, size_t* sig_len);

	/**
	 * @brief Verifies a DSA signature over a precomputed hash.
	 *
	 * @param key     DSA key; a public-only key is enough.
	 * @param alg     Hash algorithm used to compute @p data.
	 * @param data    The hash that was signed.
	 * @param len     Length of @p data; must equal wcr_hash_size(@p alg).
	 * @param sig     DER signature to check.
	 * @param sig_len Length of @p sig in bytes.
	 * @return WCR_OK if valid, WCR_ERR_AUTH if invalid or malformed,
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_dsa_verify(DSA* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, const unsigned char* sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_LEGACY_DSA_H */
