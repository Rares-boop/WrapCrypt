#ifndef WRAPCRYPT_ENGINE_H
#define WRAPCRYPT_ENGINE_H

#include <stddef.h>
#include <wrapcrypt/common.h>

#ifdef __cplusplus
extern "C" {
#endif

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
	 * Encrypts in_path into out_path with AES in the given mode and
	 * HMAC-SHA256 over the header and ciphertext (encrypt-then-MAC).
	 * Encryption and MAC keys are derived from master with HKDF and a random
	 * per-file salt. out_path must not exist; it appears only on success.
	 *
	 * master_len must be 16, 24 or 32.
	 * Returns WCR_OK or a negative wcr_err.
	 */
	WCR_MUST_CHECK int wcr_encrypt_file(wcr_aes_mode mode,
		const unsigned char* master, size_t master_len,
		const char* in_path, const char* out_path);

	/*
	 * Verifies and decrypts a file produced by wcr_encrypt_file. The mode is
	 * read from the header. out_path must not exist; it appears only if the
	 * authentication tag is valid, otherwise WCR_ERR_AUTH is returned and
	 * nothing is written.
	 *
	 * Returns WCR_OK or a negative wcr_err.
	 */
	WCR_MUST_CHECK int wcr_decrypt_file(const unsigned char* master, size_t master_len,
		const char* in_path, const char* out_path);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_ENGINE_H */
