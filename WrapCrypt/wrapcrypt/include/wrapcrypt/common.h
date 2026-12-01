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

#ifdef  __cplusplus
extern "C" {
#endif

	/* Result of loading a keypair from a folder (shared by RSA and ECDSA). */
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

#ifdef __cplusplus
}
#endif // ! _cplusplus


#endif // !WRAPCRYPT_COMMON_H


