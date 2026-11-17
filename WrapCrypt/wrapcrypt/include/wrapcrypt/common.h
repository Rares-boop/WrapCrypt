#ifndef WRAPCRYPT_COMMON_H
#define WRAPCRYPT_COMMON_H

#include <stddef.h>

#ifdef  __cplusplus
extern "C" {
#endif

	void free_password(char** password);
	void secure_wipe(void* buf, size_t len);

#ifdef __cplusplus
}
#endif // ! _cplusplus


#endif // !WRAPCRYPT_COMMON_H


