/**
 * @file ecdh.h
 * @brief ECDH key agreement with HKDF key derivation.
 */

#ifndef WRAPCRYPT_ECDH_H
#define WRAPCRYPT_ECDH_H

#include <stddef.h>
#include <openssl/ec.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 * @brief Derives a shared key from our private key and the peer's public key.
	 *
	 * Computes the ECDH shared secret and passes it through HKDF. The raw secret
	 * is never returned. Both parties get the same key if they use the same
	 * @p alg, @p salt, @p info and @p out_len.
	 *
	 * @warning ECDH alone does not authenticate the peer. Verify where @p peer
	 *          came from, e.g. with a signature, or a man in the middle can
	 *          replace it.
	 *
	 * @param key      Our EC key; must contain the private part.
	 * @param peer     Peer's public key, on the same curve as @p key.
	 * @param alg      Hash algorithm for HKDF.
	 * @param salt     Optional salt; may be NULL if @p salt_len is 0.
	 * @param salt_len Length of @p salt in bytes.
	 * @param info     Optional context, e.g. "enc" or "mac", to derive separate
	 *                 keys; may be NULL if @p info_len is 0.
	 * @param info_len Length of @p info in bytes.
	 * @param out      Output buffer for the derived key.
	 * @param out_len  Number of bytes to derive.
	 *
	 * @return WCR_OK on success,
	 *         WCR_ERR_ARGS on bad arguments, a missing private key or different curves,
	 *         WCR_ERR_FORMAT if @p peer is not a valid public key,
	 *         WCR_ERR_MEMORY or WCR_ERR_CRYPTO on failure.
	 *         On failure after argument checks, @p out is wiped.
	 */
	WCR_API WCR_MUST_CHECK int wcr_ecdh_derive(const EC_KEY* key, const EC_KEY* peer, wcr_hash_alg alg,
		const unsigned char* salt, size_t salt_len,
		const unsigned char* info, size_t info_len,
		unsigned char* out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_ECDH_H */
