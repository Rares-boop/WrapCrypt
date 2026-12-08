#ifndef WRAPCRYPT_ENGINE_H
#define WRAPCRYPT_ENGINE_H

#include <stddef.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	/* Ciphers for wcr_file_opts. Stored in the file header: never renumber, only append. */
	typedef enum {
		WCR_CIPHER_AES = 0
	} wcr_cipher;

	/* AES modes for wcr_encrypt_file. Values are stored in the file header:
	   never renumber, only append. */
	typedef enum {
		WCR_MODE_CTR = 0,   /* recommended */
		WCR_MODE_CBC = 1,
		WCR_MODE_CFB = 2,
		WCR_MODE_OFB = 3,
		WCR_MODE_PCBC = 4
	} wcr_aes_mode;

	/*
	 * Options for wcr_encrypt_file / wcr_encrypt_file_password.
	 * Always call wcr_file_opts_init first, then change only what you need.
	 * Fields may be added at the end in later versions.
	 */
	typedef struct wcr_file_opts {
		size_t        size;         /* set by wcr_file_opts_init, do not touch */
		wcr_cipher    cipher;       /* only WCR_CIPHER_AES in v1, default AES */
		wcr_aes_mode  mode;         /* default WCR_MODE_CTR */
		wcr_hash_alg  mac_alg;      /* WCR_HASH_SHA256 / SHA384 / SHA512, default SHA256 */
		unsigned int  iterations;   /* password only; 100000..10000000, default 600000 */
	} wcr_file_opts;

	/* Fills opts with safe defaults. */
	void wcr_file_opts_init(wcr_file_opts* opts);

	/*
	 * Encrypts in_path into out_path with encrypt-then-MAC: AES in opts->mode,
	 * HMAC with opts->mac_alg over the header and ciphertext. Encryption and
	 * MAC keys are derived from key with HKDF and a random per-file salt.
	 * opts may be NULL for defaults. key_len must be 16, 24 or 32.
	 * out_path must not exist; it appears only on success.
	 * Returns WCR_OK or a negative wcr_err.
	 */
	WCR_MUST_CHECK int wcr_encrypt_file(const wcr_file_opts* opts,
		const unsigned char* key, size_t key_len,
		const char* in_path, const char* out_path);

	/*
	 * Verifies and decrypts a file produced by wcr_encrypt_file. All parameters
	 * are read from the header. out_path must not exist; it appears only if the
	 * authentication tag is valid, otherwise WCR_ERR_AUTH is returned and
	 * nothing is written.
	 * Returns WCR_OK or a negative wcr_err.
	 */
	WCR_MUST_CHECK int wcr_decrypt_file(const unsigned char* key, size_t key_len,
		const char* in_path, const char* out_path);

	/* Same as wcr_encrypt_file, with the key derived from password by PBKDF2. */
	WCR_MUST_CHECK int wcr_encrypt_file_password(const wcr_file_opts* opts,
		const char* password, const char* in_path, const char* out_path);

	/* Same as wcr_decrypt_file for files produced by wcr_encrypt_file_password. */
	WCR_MUST_CHECK int wcr_decrypt_file_password(const char* password,
		const char* in_path, const char* out_path);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_ENGINE_H */
