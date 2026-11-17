#ifndef DES_H
#define DES_H

#include <openssl/des.h>

#define DES_BLOCK_SIZE DES_KEY_SZ
#define DES_IV_SIZE DES_KEY_SZ

#ifdef __cplusplus
extern "C" {
#endif

	int set_des_key(DES_cblock* key, DES_key_schedule* schedule);
	int des_cbc_encrypt_file(const DES_key_schedule* schedule, const char* input, const char* output);
	int des_cbc_decrypt_file(const DES_key_schedule* schedule, const char* input, const char* output);

#ifdef __cplusplus
}
#endif

#endif /* DES_Hs */

