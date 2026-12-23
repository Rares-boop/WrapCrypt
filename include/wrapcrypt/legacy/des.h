#ifndef WRAPCRYPT_LEGACY_DES_H
#define WRAPCRYPT_LEGACY_DES_H

/*
 * LEGACY: single DES is broken (56-bit key, brute-forced in hours) and these
 * functions add no authentication. Kept only to read old files. Do not use
 * for new data: use wcr_encrypt_file (engine.h) instead.
 */

#include <openssl/des.h>
#include <wrapcrypt/common.h>

#define WCR_DES_BLOCK_SIZE DES_KEY_SZ   /**< 8 bytes */
#define WCR_DES_IV_SIZE    DES_KEY_SZ   /**< 8 bytes */

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 * @brief Generates a random DES key and its key schedule.
	 *
	 * The key has odd parity and is checked against the known weak keys.
	 *
	 * @param key       receives the key
	 * @param schedule  receives the key schedule used by the file functions
	 * @return WCR_OK, WCR_ERR_ARGS or WCR_ERR_CRYPTO. On error both outputs are wiped.
	 */
	WCR_API WCR_MUST_CHECK int wcr_des_set_key(DES_cblock* key, DES_key_schedule* schedule);

	/**
	 * @brief Encrypts a file with DES-CBC and PKCS#7 padding (no authentication).
	 *
	 * Output format: random IV (8 bytes) || ciphertext. out_path is overwritten
	 * if it exists; on error it is removed.
	 *
	 * @param schedule  key schedule from wcr_des_set_key
	 * @param in_path   file to encrypt
	 * @param out_path  output file
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND (in_path), WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_des_cbc_encrypt_file(const DES_key_schedule* schedule,
		const char* in_path, const char* out_path);

	/**
	 * @brief Decrypts a file produced by wcr_des_cbc_encrypt_file.
	 *
	 * The file is not authenticated: a wrong key or a modified file is usually
	 * reported as WCR_ERR_FORMAT (bad padding), but may also decrypt to garbage
	 * without any error. Distinct padding errors form a padding oracle, so do
	 * not expose these results to an attacker. out_path is overwritten if it
	 * exists; on error it is removed.
	 *
	 * @param schedule  key schedule used for encryption
	 * @param in_path   encrypted file
	 * @param out_path  output file
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND (in_path),
	 *         WCR_ERR_FORMAT (bad length or padding) or WCR_ERR_IO
	 */
	WCR_API WCR_MUST_CHECK int wcr_des_cbc_decrypt_file(const DES_key_schedule* schedule,
		const char* in_path, const char* out_path);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_LEGACY_DES_H */
