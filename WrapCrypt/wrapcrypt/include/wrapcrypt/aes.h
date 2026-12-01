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
#include <wrapcrypt/common.h>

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

	/**
	 * Saves an AES master key to dir/name, wrapped with a password-derived key
	 * (PBKDF2-HMAC-SHA256 -> AES-256 Key Wrap, RFC 3394). Refuses to overwrite
	 * an existing file.
	 *
	 * File format (big-endian):
	 *   magic "WCRK" (4) | version (1) | iterations (4) | salt (16) |
	 *   key_len (1) | wrapped key (key_len + 8)
	 *
	 * @param dir         folder for the key file (created if missing)
	 * @param name        file name: [A-Za-z0-9._-], max 64, not starting with '.'
	 * @param password    protects the key, never stored
	 * @param master_key  raw key; caller keeps ownership and wipes it
	 * @param key_len     16, 24 or 32
	 * @return 0 on success, -1 on error (no file is left behind)
	 */
	int aes_save_master_key(const char* dir, const char* name, const char* password,
		const unsigned char* master_key, size_t key_len);

	/**
	 * Loads an AES master key saved with aes_save_master_key (see it for the
	 * file format). The key is unwrapped with a KEK derived from password.
	 *
	 * @param dir             folder containing the key file
	 * @param name            file name: [A-Za-z0-9._-], max 64, not starting with '.'
	 * @param password        password used when the key was saved
	 * @param master_key_out  receives the key; caller owns the buffer and wipes it
	 * @param key_len         expected key length: 16, 24 or 32; must match the file
	 * @return 0 on success, -1 on error (wrong password, corrupted or missing file,
	 *         invalid arguments). On error master_key_out is zeroed and must not be
	 *         used. The key file is never modified.
	 */
	WCR_MUST_CHECK int aes_load_master_key(const char* dir, const char* name, const char* password,
		unsigned char* master_key_out, size_t key_len);

#ifdef __cplusplus
}
#endif

#endif /* AES_H */
