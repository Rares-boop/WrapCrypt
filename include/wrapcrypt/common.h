/**
 * @file common.h
 * @brief Shared definitions for wrapcrypt: return codes, secure wiping and helpers.
 */

#ifndef WRAPCRYPT_COMMON_H
#define WRAPCRYPT_COMMON_H

#include <stddef.h>
#include <wrapcrypt/export.h>

 /* Library version. wcr_version() gives the version of the library actually loaded. */
#define WCR_VERSION_MAJOR  1
#define WCR_VERSION_MINOR  0
#define WCR_VERSION_PATCH  0
#define WCR_VERSION_STRING "1.0.0"

 /**
  * @def WCR_MUST_CHECK
  * @brief Marks a function whose return value must not be ignored.
  */
#if defined(_MSC_VER)
#include <sal.h>
#define WCR_MUST_CHECK _Check_return_
#elif defined(__GNUC__) || defined(__clang__)
#define WCR_MUST_CHECK __attribute__((warn_unused_result))
#else
#define WCR_MUST_CHECK
#endif

#define WCR_AES_IV_LEN    16  /**< AES IV / block length in bytes. */
#define WCR_AES_128_BYTES 16  /**< AES-128 key length in bytes. */
#define WCR_AES_192_BYTES 24  /**< AES-192 key length in bytes. */
#define WCR_AES_256_BYTES 32  /**< AES-256 key length in bytes. */

#ifdef  __cplusplus
extern "C" {
#endif

	/**
	 * @brief Return codes used by every wrapcrypt function.
	 *
	 * Functions return @c int holding one of these values:
	 * @c 0 on success, a negative value on error.
	 * Check errors with @c rc < 0.
	 *
	 * @note Values are part of the ABI: never renumber, only append new codes.
	 */
	typedef enum {
		WCR_OK = 0,            /**< Success. */
		WCR_ERR_ARGS = -1,     /**< Invalid argument (NULL pointer, bad length, bad name). */
		WCR_ERR_MEMORY = -2,   /**< Memory allocation failed. */
		WCR_ERR_IO = -3,       /**< File read, write, flush or rename failed. */
		WCR_ERR_NOT_FOUND = -4,/**< Input file or key does not exist. */
		WCR_ERR_EXISTS = -5,   /**< Output file or key already exists. */
		WCR_ERR_FORMAT = -6,   /**< Input is truncated, malformed or has invalid padding. */
		WCR_ERR_AUTH = -7,     /**< Authentication failed (wrong key/password, bad tag or signature). */
		WCR_ERR_CRYPTO = -8    /**< OpenSSL operation failed. */
	} wcr_err;

	/**
	 * @brief Zeroes a buffer in a way the compiler cannot optimize away.
	 *
	 * @param buf Buffer to wipe. NULL is ignored.
	 * @param len Number of bytes to wipe.
	 */
	WCR_API void wcr_secure_wipe(void* buf, size_t len);

	/**
	 * @brief Wipes a heap string, frees it and sets the pointer to NULL.
	 *
	 * Wipes @c strlen(*str) + 1 bytes before freeing.
	 *
	 * @param str Address of the string pointer. NULL or *str == NULL is ignored.
	 */
	WCR_API void wcr_free_string(char** str);

	/**
	 * @brief Returns a short English description of a wrapcrypt return code.
	 *
	 * @param code A ::wcr_err value.
	 * @return A static string; never NULL. Unknown codes give "unknown error".
	 *         The string must not be freed or modified.
	 */
	WCR_API const char* wcr_strerror(int code);

	/**
	 * @brief Returns the version of the library, e.g. "1.0.0".
	 *
	 * Compare it with WCR_VERSION_STRING to detect a DLL that does not match
	 * the headers the program was compiled with.
	 *
	 * @return A static string; must not be freed or modified.
	 */
	WCR_API const char* wcr_version(void);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_COMMON_H */
