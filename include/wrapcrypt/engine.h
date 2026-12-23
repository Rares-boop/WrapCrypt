#ifndef WRAPCRYPT_ENGINE_H
#define WRAPCRYPT_ENGINE_H

#include <stddef.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

#ifdef __cplusplus
extern "C" {
#endif

	/** Ciphers for wcr_file_opts. Stored in the file header: never renumber, only append. */
	typedef enum {
		WCR_CIPHER_AES = 0   /**< AES-128/192/256, selected by the key length */
	} wcr_cipher;

	/**
	 * AES modes for wcr_file_opts. All modes are authenticated (encrypt-then-MAC);
	 * CBC and PCBC add PKCS#7 padding. Stored in the file header: never renumber,
	 * only append.
	 */
	typedef enum {
		WCR_MODE_CTR = 0,    /**< recommended */
		WCR_MODE_CBC = 1,
		WCR_MODE_CFB = 2,
		WCR_MODE_OFB = 3,
		WCR_MODE_PCBC = 4
	} wcr_aes_mode;

	/**
	 * @brief Options for wcr_encrypt_file and wcr_encrypt_file_password.
	 *
	 * Always call wcr_file_opts_init first, then change only what you need.
	 * Fields may be added at the end in later versions.
	 */
	typedef struct wcr_file_opts {
		size_t        size;         /**< set by wcr_file_opts_init, do not touch */
		wcr_cipher    cipher;       /**< only WCR_CIPHER_AES in v1 (default) */
		wcr_aes_mode  mode;         /**< default WCR_MODE_CTR */
		wcr_hash_alg  mac_alg;      /**< WCR_HASH_SHA256 (default), SHA384 or SHA512 */
		unsigned int  iterations;   /**< password only: 100000..10000000, default 600000 */
	} wcr_file_opts;

	/**
	 * @brief Fills opts with safe defaults: AES, CTR, HMAC-SHA256, 600000 iterations.
	 * @param opts  options to initialize; NULL is ignored
	 */
	WCR_API void wcr_file_opts_init(wcr_file_opts* opts);

	/**
	 * @brief Encrypts a file with a key (encrypt-then-MAC).
	 *
	 * AES in opts->mode, HMAC with opts->mac_alg over the header and the ciphertext.
	 * The encryption and MAC keys are derived from key with HKDF and a random
	 * per-file salt. The output is written to out_path + ".tmp" and renamed only
	 * on success. The output is the input size plus the header (41 bytes), the tag
	 * (32, 48 or 64 bytes) and, for CBC and PCBC, 1 to 16 bytes of padding.
	 *
	 * @param opts      options, or NULL for the defaults
	 * @param key       16, 24 or 32 bytes
	 * @param key_len   key length in bytes
	 * @param in_path   file to encrypt
	 * @param out_path  must not exist
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_NOT_FOUND (in_path),
	 *         WCR_ERR_EXISTS (out_path), WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_encrypt_file(const wcr_file_opts* opts,
		const unsigned char* key, size_t key_len,
		const char* in_path, const char* out_path);

	/**
	 * @brief Verifies and decrypts a file produced by wcr_encrypt_file.
	 *
	 * Mode, MAC algorithm and salt are read from the header. The tag is checked
	 * before the last block is decrypted and unpadded. out_path appears only if
	 * the tag is valid; otherwise nothing is left on disk.
	 *
	 * @param key       the key used for encryption
	 * @param key_len   16, 24 or 32
	 * @param in_path   encrypted file
	 * @param out_path  must not exist
	 * @return WCR_OK, WCR_ERR_ARGS, WCR_ERR_MEMORY, WCR_ERR_NOT_FOUND (in_path),
	 *         WCR_ERR_EXISTS (out_path), WCR_ERR_FORMAT (not a wrapcrypt file or
	 *         unsupported header), WCR_ERR_AUTH (wrong key or modified file),
	 *         WCR_ERR_IO or WCR_ERR_CRYPTO
	 */
	WCR_API WCR_MUST_CHECK int wcr_decrypt_file(const unsigned char* key, size_t key_len,
		const char* in_path, const char* out_path);

	/**
	 * @brief Same as wcr_encrypt_file, with the key derived from a password.
	 *
	 * The key is derived with PBKDF2 (opts->mac_alg, opts->iterations, the per-file
	 * salt); the iteration count is stored in the header (45 bytes in this mode).
	 *
	 * @param opts      options, or NULL for the defaults
	 * @param password  must not be NULL or empty
	 * @param in_path   file to encrypt
	 * @param out_path  must not exist
	 * @return same codes as wcr_encrypt_file
	 */
	WCR_API WCR_MUST_CHECK int wcr_encrypt_file_password(const wcr_file_opts* opts,
		const char* password, const char* in_path, const char* out_path);

	/**
	 * @brief Same as wcr_decrypt_file, for files produced by wcr_encrypt_file_password.
	 *
	 * The iteration count is read from the header and must be within
	 * 100000..10000000, so a forged header cannot make decryption run forever.
	 *
	 * @param password  the password used for encryption
	 * @param in_path   encrypted file
	 * @param out_path  must not exist
	 * @return same codes as wcr_decrypt_file; WCR_ERR_AUTH also for a wrong password
	 */
	WCR_API WCR_MUST_CHECK int wcr_decrypt_file_password(const char* password,
		const char* in_path, const char* out_path);

#ifdef __cplusplus
}
#endif

#endif /* WRAPCRYPT_ENGINE_H */
