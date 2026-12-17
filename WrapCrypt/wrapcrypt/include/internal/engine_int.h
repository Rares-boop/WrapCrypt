#ifndef WRAPCRYPT_INTERNAL_ENGINE_INT_H
#define WRAPCRYPT_INTERNAL_ENGINE_INT_H

/* Internal to wrapcrypt: not installed, not part of the public API. */

#define WCR_MODE_NEEDS_PADDING 0x1u

#include <stdio.h>
#include <openssl/aes.h>
#include <openssl/hmac.h>
#include <wrapcrypt/engine.h>
#include <wrapcrypt/common.h>
#include <wrapcrypt/hash.h>

/*
 * ---- File format (version 1) ----
 *
 * All multi-byte integers are big-endian.
 *
 *   offset  size  field
 *   0       4     magic "WCRF"
 *   4       1     version (WCR_FILE_VERSION)
 *   5       1     cipher   (wcr_cipher)
 *   6       1     mode     (wcr_aes_mode)
 *   7       1     mac_alg  (wcr_hash_alg)
 *   8       1     key_type (wcr_key_type)
 *   9       4     iterations          only if key_type == WCR_KEY_TYPE_PASSWORD
 *   9 / 13  16    salt                for HKDF (and PBKDF2 with a password)
 *   25 / 29 16    iv
 *   ...           ciphertext
 *   end - T T     tag = HMAC(k_mac, header || ciphertext), T = hash_size(mac_alg)
 *
 * k_enc = HKDF(salt, key, "wrapcrypt file v1 enc", 32)
 * k_mac = HKDF(salt, key, "wrapcrypt file v1 mac", 32)
 */

#define WCR_FILE_MAGIC              "WCRF"
#define WCR_FILE_MAGIC_LEN          4
#define WCR_FILE_VERSION            1
#define WCR_FILE_SALT_LEN           16
#define WCR_FILE_KEY_LEN            32      /* AES-256 key and HMAC key */
#define WCR_FILE_TAG_MAX            WCR_HASH_MAX_SIZE   /* real tag = hash_size(mac_alg) */
#define WCR_FILE_ITER_LEN           4
#define WCR_FILE_BYTE_FIELDS        5       /* version, cipher, mode, mac_alg, key_type */
#define WCR_FILE_HEADER_MAX         (WCR_FILE_MAGIC_LEN + WCR_FILE_BYTE_FIELDS + \
                                     WCR_FILE_ITER_LEN + WCR_FILE_SALT_LEN + WCR_AES_IV_LEN)

 /* Defaults for wcr_file_opts_init */
#define WCR_FILE_DEFAULT_HASH       WCR_HASH_SHA256
#define WCR_FILE_DEFAULT_ITERATIONS 600000

/* Accepted iteration range (encrypt options and decrypt header) */
#define WCR_FILE_MIN_ITERATIONS     100000
#define WCR_FILE_MAX_ITERATIONS     10000000

#define WCR_FILE_CHUNK_SIZE         (64 * 1024)

/* How the file key was obtained. Stored in the header: never renumber. */
typedef enum {
	WCR_KEY_TYPE_KEY = 0,   /* caller passed a key (e.g. from the keystore) */
	WCR_KEY_TYPE_PASSWORD = 1    /* key derived from a password with PBKDF2 */
} wcr_key_type;

/* Parsed / to-be-written file header. */
typedef struct wcr_file_header {
	wcr_cipher    cipher;
	wcr_aes_mode  mode;
	wcr_hash_alg  mac_alg;
	wcr_key_type  key_type;
	unsigned int  iterations;                 /* only when key_type == PASSWORD */
	unsigned char salt[WCR_FILE_SALT_LEN];
	unsigned char iv[WCR_AES_IV_LEN];
} wcr_file_header;

/*
 * Per-file state for one AES mode, shared by all modes.
 * Created on the engine's stack, filled by the mode's init, wiped by the engine
 * on every exit path. Holds the expanded key: never copy it around.
 */
typedef struct wcr_mode_ctx {
	AES_KEY key;                        /* expanded AES key */
	unsigned char iv[WCR_AES_IV_LEN];       /* CTR: starting counter, never modified;
										   chained modes: previous block */
	unsigned long long block;           /* CTR: index of the next keystream block */
	unsigned char ks[AES_BLOCK_SIZE];   /* stream modes: current keystream block */
	unsigned int num;                   /* stream modes: bytes of ks already used (0..15) */
} wcr_mode_ctx;

/* Operations of one AES mode. One entry per mode in modes.c. */
typedef struct wcr_mode_ops {
	int (*init)(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
		const unsigned char* iv, int enc);
	int (*encrypt)(wcr_mode_ctx* ctx, const unsigned char* in,
		unsigned char* out, size_t len);
	int (*decrypt)(wcr_mode_ctx* ctx, const unsigned char* in,
		unsigned char* out, size_t len);
	unsigned flags;
} wcr_mode_ops;

/* Returns the ops for mode, or NULL if the mode is unknown or not supported. */
const wcr_mode_ops* wcr_mode_get(wcr_aes_mode mode);

/* ---- modes.c ---- */
/* CTR: same function for both directions; enc is ignored. */
int wcr_ctr_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc);
int wcr_ctr_update(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);

/* CBC: len must be a multiple of AES_BLOCK_SIZE (padding is done by the engine).
   in and out may be the same buffer. */
int wcr_cbc_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc);
int wcr_cbc_encrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);
int wcr_cbc_decrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);

/* OFB: same function for both directions; enc is ignored. */
int wcr_ofb_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc);
int wcr_ofb_update(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);

/* CFB-128: stream mode, no padding. Encrypt and decrypt differ in what is fed back. */
int wcr_cfb_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc);
int wcr_cfb_encrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);
int wcr_cfb_decrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);

/* PCBC: block mode, len must be a multiple of AES_BLOCK_SIZE (padding by the engine).
   in and out may be the same buffer. */
int wcr_pcbc_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc);
int wcr_pcbc_encrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);
int wcr_pcbc_decrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len);

/* ---- keys.c ---- */
/* 1 if alg is accepted for the file MAC and key derivation, 0 otherwise. */
int wcr_mac_alg_allowed(wcr_hash_alg alg);

/* 1 if cipher is supported by this version, 0 otherwise. */
int wcr_cipher_allowed(wcr_cipher cipher);

/* Derives k_enc and k_mac from key and salt (see the format above). */
int wcr_derive_keys(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
	const unsigned char salt[WCR_FILE_SALT_LEN],
	unsigned char k_enc[WCR_FILE_KEY_LEN], unsigned char k_mac[WCR_FILE_KEY_LEN]);

/* ---- header.c ---- */
/*
 * Serializes header to f and feeds the same bytes to mac, so the header is
 * always covered by the tag. Values are not validated here: the caller must
 * have checked them. Returns WCR_OK, WCR_ERR_ARGS, WCR_ERR_IO or WCR_ERR_CRYPTO.
 */
int wcr_write_header(FILE* f, HMAC_CTX* mac, const wcr_file_header* header);

/*
 * Reads and validates a file header. Fills h and copies the exact header bytes
 * into raw (raw_len bytes) so the caller can feed them to the MAC once the keys
 * are known. Returns WCR_OK, WCR_ERR_FORMAT, WCR_ERR_IO or WCR_ERR_ARGS.
 */
int wcr_read_header(FILE* f, wcr_file_header* h,
	unsigned char raw[WCR_FILE_HEADER_MAX], size_t* raw_len);

#endif /* WRAPCRYPT_INTERNAL_ENGINE_INT_H */