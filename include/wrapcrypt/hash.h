#ifndef WRAPCRYPT_HASH_H
#define WRAPCRYPT_HASH_H

#include <stddef.h>
#include <wrapcrypt/common.h>

#define WCR_HASH_MAX_SIZE 64   /* SHA-512, largest supported digest */

#ifdef __cplusplus
extern "C" {
#endif

	typedef enum {
		WCR_HASH_MD5 = 0,      /**< legacy: broken, NOT for security (checksums/compat only) */
		WCR_HASH_SHA1 = 1,     /**< legacy: broken for collisions, compatibility only */
		WCR_HASH_SHA256 = 2,
		WCR_HASH_SHA384 = 3,
		WCR_HASH_SHA512 = 4
		/* values are stored in WCRF file headers: never renumber, only append */
	} wcr_hash_alg;

	/**
	 * @brief Digest size of a hash algorithm.
	 * @param alg  hash algorithm
	 * @return 16, 20, 32, 48 or 64, or 0 if alg is invalid
	 */
	WCR_API size_t wcr_hash_size(wcr_hash_alg alg);

	/**
	 * @brief Hashes a buffer.
	 * @param alg   hash algorithm
	 * @param data  input; may be NULL only when len is 0
	 * @param len   input length in bytes
	 * @param out   receives wcr_hash_size(alg) bytes
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_hash(wcr_hash_alg alg, const unsigned char* data, size_t len,
		unsigned char* out);

	/**
	 * @brief Hashes the contents of a file, read in chunks (any size).
	 * @param alg   hash algorithm
	 * @param path  file to hash
	 * @param out   receives wcr_hash_size(alg) bytes
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND, WCR_ERR_MEMORY, WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_hash_file(wcr_hash_alg alg, const char* path, unsigned char* out);

	/**
	 * @brief HMAC (RFC 2104) of a buffer.
	 * @param alg      hash algorithm
	 * @param key      HMAC key, must not be NULL
	 * @param key_len  key length in bytes, must be > 0
	 * @param data     input; may be NULL only when len is 0
	 * @param len      input length in bytes
	 * @param out      receives wcr_hash_size(alg) bytes
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_hmac(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
		const unsigned char* data, size_t len, unsigned char* out);

	/**
	 * @brief HMAC (RFC 2104) of the contents of a file, read in chunks (any size).
	 * @param alg      hash algorithm
	 * @param key      HMAC key, must not be NULL
	 * @param key_len  key length in bytes, must be > 0
	 * @param path     file to authenticate
	 * @param out      receives wcr_hash_size(alg) bytes
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND, WCR_ERR_MEMORY, WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_hmac_file(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
		const char* path, unsigned char* out);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_HASH_H */
