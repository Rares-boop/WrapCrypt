#ifndef WRAPCRYPT_LEGACY_AES_H
#define WRAPCRYPT_LEGACY_AES_H

/*
 * LEGACY: raw AES file encryption without authentication. A modified file is
 * not detected, and CBC/PCBC padding errors form a padding oracle. Kept for
 * compatibility only. For new data use wcr_encrypt_file (engine.h), which adds
 * a MAC, key derivation and atomic writes.
 *
 * File format, all modes: IV (16 random bytes) || ciphertext.
 *   CBC, PCBC: PKCS#7 padding, ciphertext is 16..n bytes in whole blocks.
 *   CFB, OFB, CTR: no padding, ciphertext has the plaintext length.
 *   CTR: the IV is the initial 128-bit counter block, incremented big-endian.
 * out_path is overwritten if it exists; on error it is removed.
 */

#include <stddef.h>
#include <openssl/aes.h>
#include <wrapcrypt/common.h>

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 * @brief Builds the AES key schedules from a raw key.
	 * @param key      16, 24 or 32 bytes
	 * @param key_len  key length in bytes
	 * @param enc      receives the encryption schedule (all modes); may be NULL
	 * @param dec      receives the decryption schedule (CBC and PCBC decryption
	 *                 only); may be NULL, but not both
	 * @return WCR_OK, WCR_ERR_ARGS or WCR_ERR_CRYPTO. On error both schedules are wiped.
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_set_key(const unsigned char* key, size_t key_len,
		AES_KEY* enc, AES_KEY* dec);

	/**
	 * @brief Encrypts a file with AES-CBC and PKCS#7 padding.
	 * @param enc       encryption schedule from wcr_aes_set_key
	 * @param in_path   file to encrypt
	 * @param out_path  output file
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND (in_path), WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_cbc_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Decrypts a file produced by wcr_aes_cbc_encrypt_file.
	 * @param dec       decryption schedule from wcr_aes_set_key
	 * @param in_path   encrypted file
	 * @param out_path  output file
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND (in_path),
	 *         WCR_ERR_FORMAT (bad length or padding) or WCR_ERR_IO
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_cbc_decrypt_file(const AES_KEY* dec, const char* in_path, const char* out_path);

	/**
	 * @brief Encrypts a file with AES-PCBC (propagating CBC) and PKCS#7 padding.
	 * @return same codes as wcr_aes_cbc_encrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_pcbc_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Decrypts a file produced by wcr_aes_pcbc_encrypt_file.
	 * @return same codes as wcr_aes_cbc_decrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_pcbc_decrypt_file(const AES_KEY* dec, const char* in_path, const char* out_path);

	/**
	 * @brief Encrypts a file with AES-CFB-128 (no padding).
	 * @return same codes as wcr_aes_cbc_encrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_cfb_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Decrypts a file produced by wcr_aes_cfb_encrypt_file. Uses the encryption schedule.
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_NOT_FOUND (in_path),
	 *         WCR_ERR_FORMAT (shorter than the IV) or WCR_ERR_IO
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_cfb_decrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Encrypts a file with AES-OFB (no padding).
	 * @return same codes as wcr_aes_cbc_encrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_ofb_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Decrypts a file produced by wcr_aes_ofb_encrypt_file. Uses the encryption schedule.
	 * @return same codes as wcr_aes_cfb_decrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_ofb_decrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Encrypts a file with AES-CTR (no padding).
	 * @return same codes as wcr_aes_cbc_encrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_ctr_encrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

	/**
	 * @brief Decrypts a file produced by wcr_aes_ctr_encrypt_file. Uses the encryption schedule.
	 * @return same codes as wcr_aes_cfb_decrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_aes_ctr_decrypt_file(const AES_KEY* enc, const char* in_path, const char* out_path);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_LEGACY_AES_H */
