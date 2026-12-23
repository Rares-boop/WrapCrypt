#ifndef WRAPCRYPT_MASTERKEY_H
#define WRAPCRYPT_MASTERKEY_H

/*
 * Password-protected storage for an AES master key.
 *
 * The key is wrapped with AES-256 Key Wrap (RFC 3394) under a KEK derived from
 * the password with PBKDF2-HMAC-SHA256 (600000 iterations, random 16-byte salt).
 * Key wrap has a built-in integrity check, so a wrong password or a modified
 * file is detected on load.
 *
 * File format (big-endian):
 *   magic "WCRK" (4) | version (1) | iterations (4) | salt (16) |
 *   key_len (1) | wrapped key (key_len + 8)
 */

#include <stddef.h>
#include <wrapcrypt/common.h>

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 * @brief Saves an AES master key to dir/name, wrapped with a password-derived key.
	 *
	 * Refuses to overwrite an existing file. On error no file is left behind.
	 *
	 * @param dir         folder for the key file (created if missing)
	 * @param name        file name: [A-Za-z0-9._-], max 64, not starting with '.'
	 * @param password    protects the key, never stored; must not be empty
	 * @param master_key  raw key; the caller keeps ownership and wipes it
	 * @param key_len     16, 24 or 32
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_EXISTS, WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_master_key_save(const char* dir, const char* name, const char* password,
		const unsigned char* master_key, size_t key_len);

	/**
	 * @brief Loads an AES master key saved with wcr_master_key_save.
	 *
	 * The iteration count read from the file must be within 100000..10000000,
	 * so a modified file cannot force a weak KDF or an endless derivation.
	 * The key file is never modified.
	 *
	 * @param dir             folder containing the key file
	 * @param name            file name: [A-Za-z0-9._-], max 64, not starting with '.'
	 * @param password        password used when the key was saved
	 * @param master_key_out  receives key_len bytes; the caller owns the buffer and wipes it
	 * @param key_len         expected key length: 16, 24 or 32; must match the file
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_NOT_FOUND,
	 *         WCR_ERR_FORMAT (not a master key file, unsupported version, wrong key
	 *         length, iteration count out of range or trailing data),
	 *         WCR_ERR_AUTH (wrong password or modified wrapped key),
	 *         WCR_ERR_IO or WCR_ERR_CRYPTO.
	 *         On error master_key_out is wiped and must not be used.
	 */
	WCR_API WCR_MUST_CHECK int wcr_master_key_load(const char* dir, const char* name, const char* password,
		unsigned char* master_key_out, size_t key_len);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_MASTERKEY_H */
