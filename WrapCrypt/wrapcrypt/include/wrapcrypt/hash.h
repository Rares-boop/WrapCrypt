#ifndef WRAPCRYPT_HASH_H
#define WRAPCRYPT_HASH_H

#include <stddef.h>
#include <wrapcrypt/common.h>

#define WCR_HASH_MAX_SIZE 64   /* SHA-512, largest supported digest */

#ifdef __cplusplus
extern "C" {
#endif

	typedef enum {
		WCR_HASH_MD5,       /* legacy: broken, NOT for security (checksums/compat only) */
		WCR_HASH_SHA1,      /* legacy: broken for collisions, compatibility only */
		WCR_HASH_SHA256,
		WCR_HASH_SHA384,
		WCR_HASH_SHA512
	} wcr_hash_alg;

	/**
	 * Digest size of alg in bytes (16, 20, 32, 48 or 64), or 0 if alg is invalid.
	 */
	size_t hash_size(wcr_hash_alg alg);

	/**
	 * Hashes len bytes of data.
	 *
	 * @param out  receives hash_size(alg) bytes
	 * @return 0 on success, -1 on error
	 */
	WCR_MUST_CHECK int hash_buffer(wcr_hash_alg alg, const unsigned char* data, size_t len,
		unsigned char* out);

	/**
	 * Hashes the contents of a file, read in chunks (works on large files).
	 *
	 * @param out  receives hash_size(alg) bytes
	 * @return 0 on success, -1 on error (invalid alg, file cannot be read)
	 */
	WCR_MUST_CHECK int hash_file(wcr_hash_alg alg, const char* path, unsigned char* out);

	/**
	 * HMAC of len bytes of data with key (RFC 2104).
	 *
	 * @param key      must not be NULL, key_len > 0
	 * @param out      receives hash_size(alg) bytes
	 * @return 0 on success, -1 on error
	 */
	WCR_MUST_CHECK int hmac(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
		const unsigned char* data, size_t len, unsigned char* out);

	/**
	 * HMAC of the contents of a file, read in chunks (works on large files).
	 *
	 * @param key      must not be NULL, key_len > 0
	 * @param out      receives hash_size(alg) bytes
	 * @return 0 on success, -1 on error (invalid arguments, file cannot be read)
	 */
	WCR_MUST_CHECK int hmac_file(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
		const char* path, unsigned char* out);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_HASH_H */
