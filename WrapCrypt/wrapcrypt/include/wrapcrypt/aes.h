#ifndef AES_H
#define AES_H

#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <Windows.h>

#define AES_IV_LEN AES_BLOCK_SIZE   /* 16 */
#define AES_128_BYTES 16
#define AES_192_BYTES 24
#define AES_256_BYTES 32

#ifdef __cplusplus
extern "C" {
#endif

	int set_aes_key(const unsigned char* key, size_t key_len, AES_KEY* enc, AES_KEY* dec);

	int aes_cbc_encrypt_file(const AES_KEY* enc, const char* input, const char* output);
	int aes_cbc_decrypt_file(const AES_KEY* dec, const char* input, const char* output);

	int aes_pcbc_encrypt_file(const AES_KEY* enc, const char* input, const char* output);
	int aes_pcbc_decrypt_file(const AES_KEY* dec, const char* input, const char* output);

	int aes_cfb_encrypt_file(const AES_KEY* enc, const char* input, const char* output);
	int aes_cfb_decrypt_file(const AES_KEY* enc, const char* input, const char* output);

	int aes_ofb_encrypt_file(const AES_KEY* enc, const char* input, const char* output);
	int aes_ofb_decrypt_file(const AES_KEY* enc, const char* input, const char* output);

	int aes_ctr_encrypt_file(const AES_KEY* enc, const char* input, const char* output);
	int aes_ctr_decrypt_file(const AES_KEY* enc, const char* input, const char* output);

	void wipe_aes_key(AES_KEY* key);
	int run_wycheproof(const char* vectors);

#ifdef __cplusplus
}
#endif

#endif /* AES_H */
