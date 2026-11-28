#include <wrapcrypt/common.h>

#include <stddef.h>
#include <stdlib.h>
#include<string.h>
#include <Windows.h>

void wcr_secure_wipe(void* buf, size_t len) {
	if (!buf || len == 0) return;
	SecureZeroMemory(buf, len);
}

void wcr_free_string(char** str) {
	if (!str || !*str) {
		return;
	}

	wcr_secure_wipe(*str, strlen(*str) + 1);

	free(*str);
	*str = NULL;
}
