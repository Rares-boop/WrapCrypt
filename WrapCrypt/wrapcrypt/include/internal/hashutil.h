#ifndef WRAPCRYPT_INTERNAL_HASHUTIL_H
#define WRAPCRYPT_INTERNAL_HASHUTIL_H

/* Internal to wrapcrypt: not installed, not part of the public API. */

#include <openssl/evp.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	/*
	 * Maps a wcr_hash_alg to its OpenSSL digest.
	 * Returns a static EVP_MD owned by OpenSSL (never free it),
	 * or NULL if alg is not a valid wcr_hash_alg.
	 * Shared by hash.c and kdf.c; callers must check for NULL.
	 */
	const EVP_MD* wcr_md_for(wcr_hash_alg alg);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_INTERNAL_HASHUTIL_H */

