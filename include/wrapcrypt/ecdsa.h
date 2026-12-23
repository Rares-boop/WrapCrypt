/**
 * @file ecdsa.h
 * @brief ECDSA signatures over a precomputed hash.
 */

#ifndef WRAPCRYPT_ECDSA_H
#define WRAPCRYPT_ECDSA_H

#include <stddef.h>
#include <openssl/ec.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 * @brief Returns the maximum size of an ECDSA signature made with @p key.
	 *
	 * Signatures are DER encoded, so the actual length varies and is usually smaller.
	 *
	 * @param key EC key (public or private).
	 * @return Maximum signature size in bytes, or 0 if @p key is NULL or empty.
	 */
	WCR_API size_t wcr_ecdsa_size(const EC_KEY* key);

	/**
	 * @brief Signs a precomputed hash with ECDSA.
	 *
	 * @param key     EC private key.
	 * @param alg     Hash algorithm used to compute @p data.
	 * @param data    The hash to sign.
	 * @param len     Length of @p data; must equal wcr_hash_size(@p alg).
	 * @param sig     Output buffer for the DER signature.
	 * @param sig_len In: capacity of @p sig, at least wcr_ecdsa_size(@p key).
	 *                Out: number of bytes written.
	 *
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 *         On failure after the argument checks, @p sig is wiped and
	 *         *@p sig_len is 0.
	 * @note WCR_HASH_MD5 is rejected by OpenSSL and gives WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ecdsa_sign(EC_KEY* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, unsigned char* sig, size_t* sig_len);

	/**
	 * @brief Verifies an ECDSA signature over a precomputed hash.
	 *
	 * @param key     EC key; a public-only key is enough.
	 * @param alg     Hash algorithm used to compute @p data.
	 * @param data    The hash that was signed.
	 * @param len     Length of @p data; must equal wcr_hash_size(@p alg).
	 * @param sig     DER signature to check.
	 * @param sig_len Length of @p sig in bytes.
	 *
	 * @return WCR_OK if valid, WCR_ERR_AUTH if invalid or malformed,
	 *         WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ecdsa_verify(EC_KEY* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, const unsigned char* sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_ECDSA_H */
