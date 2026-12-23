#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <openssl/crypto.h>
#endif

#include <wrapcrypt/common.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

void wcr_secure_wipe(void* buf, size_t len) {
	if (!buf || len == 0) return;
#ifdef _WIN32
	SecureZeroMemory(buf, len);
#else
	OPENSSL_cleanse(buf, len);
#endif
}

void wcr_free_string(char** str) {
	if (!str || !*str) {
		return;
	}

	wcr_secure_wipe(*str, strlen(*str) + 1);

	free(*str);
	*str = NULL;
}

const char* wcr_version(void) {
	return WCR_VERSION_STRING;
}

const char* wcr_strerror(int code) {
	switch (code) {
	case WCR_OK:            return "success";
	case WCR_ERR_ARGS:      return "invalid arguments";
	case WCR_ERR_MEMORY:    return "out of memory";
	case WCR_ERR_IO:        return "I/O error";
	case WCR_ERR_NOT_FOUND: return "file or key not found";
	case WCR_ERR_EXISTS:    return "file or key already exists";
	case WCR_ERR_FORMAT:    return "invalid or unsupported file format";
	case WCR_ERR_AUTH:      return "authentication failed (wrong key or modified data)";
	case WCR_ERR_CRYPTO:    return "internal cryptographic error";
	default:                return "unknown error";
	}
}

