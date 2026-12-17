#ifndef WRAPCRYPT_COMMON_H
#define WRAPCRYPT_COMMON_H

#include <stddef.h>

#if defined(_MSC_VER)
#include <sal.h>
#define WCR_MUST_CHECK _Check_return_
#elif defined(__GNUC__) || defined(__clang__)
#define WCR_MUST_CHECK __attribute__((warn_unused_result))
#else
#define WCR_MUST_CHECK
#endif

#define WCR_AES_IV_LEN    16
#define WCR_AES_128_BYTES 16
#define WCR_AES_192_BYTES 24
#define WCR_AES_256_BYTES 32

#ifdef  __cplusplus
extern "C" {
#endif

	/*
	 * Return codes. Functions return int with one of these values:
	 *   0         success
	 *   > 0       success with extra information
	 *   < 0       error
	 * Values are part of the ABI: never renumber, only append new codes.
	 */
	typedef enum {
		WCR_CREATED = 1,   /* success: the key did not exist and was created */
		WCR_OK = 0,
		WCR_ERR_ARGS = -1,
		WCR_ERR_MEMORY = -2,
		WCR_ERR_IO = -3,
		WCR_ERR_NOT_FOUND = -4,
		WCR_ERR_EXISTS = -5,
		WCR_ERR_FORMAT = -6,
		WCR_ERR_AUTH = -7,
		WCR_ERR_CRYPTO = -8
	} wcr_err;

	/* Result of loading a keypair from a folder (shared by RSA and ECDSA). */
	/* Deprecated: replaced by wcr_err (WCR_OK / WCR_CREATED / WCR_ERR_*).
	Kept until the RSA and ECDSA keystores are migrated. */
	typedef enum {
		WCR_KEY_OK,        /* existing key loaded and validated */
		WCR_KEY_MISSING,   /* no key file in the folder */
		WCR_KEY_ERROR,     /* any failure */
		WCR_KEY_CREATED    /* no key existed, a new one was generated and saved */
	} wcr_key_status;

	/* Zeroes len bytes in a way the compiler cannot optimize away. */
	void wcr_secure_wipe(void* buf, size_t len);

	/* Wipes a heap string (strlen + 1), frees it and sets the pointer to NULL. */
	void wcr_free_string(char** str);

	/*
	 * Returns a short static English description of a wrapcrypt return code.
	 * Never returns NULL; unknown codes give "unknown error".
	 * The string must not be freed or modified.
	 */
	const char* wcr_strerror(int code);

#ifdef __cplusplus
}
#endif // ! __cplusplus


#endif // !WRAPCRYPT_COMMON_H


