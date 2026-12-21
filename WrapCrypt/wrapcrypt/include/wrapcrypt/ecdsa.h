#ifndef WRAPCRYPT_ECDSA_H
#define WRAPCRYPT_ECDSA_H

#include <stddef.h>
#include <openssl/ec.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	WCR_MUST_CHECK int wcr_ec_sign(EC_KEY* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, unsigned char* sig, size_t* sig_len);

	WCR_MUST_CHECK int wcr_ec_verify(EC_KEY* key, wcr_hash_alg alg, const unsigned char* data,
		size_t len, const unsigned char* sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_ECDSA_H */