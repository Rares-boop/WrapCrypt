#include <wrapcrypt/common.h>

#include <stddef.h>
#include <stdlib.h>
#include<string.h>
#include <Windows.h>

void secure_wipe(void* buf, size_t len) {
	if (!buf || len == 0) return;
	SecureZeroMemory(buf, len);
}

void free_password(char** password) {
	if (!password || !*password) {
		return;
	}

	secure_wipe(*password, strlen(*password) + 1);

	free(*password);
	*password = NULL;
}
