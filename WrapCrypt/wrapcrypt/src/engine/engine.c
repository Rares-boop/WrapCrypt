#include <wrapcrypt/engine.h>
#include <wrapcrypt/aes.h>
#include <wrapcrypt/hash.h>
#include <wrapcrypt/kdf.h>
#include <openssl/hmac.h>
#include <string.h>

#define WCR_FILE_MAGIC              "WCRF"
#define WCR_FILE_MAGIC_LEN          4
#define WCR_FILE_VERSION            1
#define WCR_FILE_SALT_LEN           16
#define WCR_FILE_KEY_LEN            32      /* AES-256 key and HMAC key */
#define WCR_FILE_TAG_MAX            WCR_HASH_MAX_SIZE   /* real tag = hash_size(mac_alg) */
#define WCR_FILE_ITER_LEN           4
#define WCR_FILE_BYTE_FIELDS        5       /* version, cipher, mode, mac_alg, key_type */
#define WCR_FILE_HEADER_MAX         (WCR_FILE_MAGIC_LEN + WCR_FILE_BYTE_FIELDS + \
                                     WCR_FILE_ITER_LEN + WCR_FILE_SALT_LEN + AES_IV_LEN)

/* Defaults for wcr_file_opts_init */
#define WCR_FILE_DEFAULT_HASH       WCR_HASH_SHA256
#define WCR_FILE_DEFAULT_ITERATIONS 600000

/* Accepted iteration range (encrypt options and decrypt header) */
#define WCR_FILE_MIN_ITERATIONS     100000
#define WCR_FILE_MAX_ITERATIONS     10000000

/* How the file key was obtained. Stored in the header: never renumber. */
typedef enum {
	WCR_KEY_TYPE_KEY = 0,   /* caller passed a key (e.g. from the keystore) */
	WCR_KEY_TYPE_PASSWORD = 1    /* key derived from a password with PBKDF2 */
} wcr_key_type;

/* Ciphers for wcr_file_opts. Stored in the file header: never renumber, only append. */
typedef enum {
	WCR_CIPHER_AES = 0
} wcr_cipher;

typedef struct wcr_file_opts {
	size_t        size;         /* set by wcr_file_opts_init, do not touch */
	wcr_cipher    cipher;       /* only WCR_CIPHER_AES in v1, default AES */
	wcr_aes_mode  mode;         /* default WCR_MODE_CTR */
	wcr_hash_alg  mac_alg;      /* WCR_HASH_SHA256 / SHA384 / SHA512, default SHA256 */
	unsigned int  iterations;   /* password only; WCR_FILE_MIN..MAX, default 600000 */
} wcr_file_opts;

/* Parsed / to-be-written file header. Internal to engine.c. */
typedef struct wcr_file_header {
	wcr_cipher    cipher;
	wcr_aes_mode  mode;
	wcr_hash_alg  mac_alg;
	wcr_key_type  key_type;
	unsigned int  iterations;                 /* only when key_type == PASSWORD */
	unsigned char salt[WCR_FILE_SALT_LEN];
	unsigned char iv[AES_IV_LEN];
} wcr_file_header;

/*
 * Per-file state for one AES mode, shared by all modes.
 * Created on the engine's stack, filled by ops->init, wiped by the engine
 * on every exit path. Holds the expanded key: never copy it around.
 */
typedef struct wcr_mode_ctx {
	AES_KEY key;                        /* expanded AES key */
	unsigned char iv[AES_IV_LEN];       /* CTR: starting counter, never modified;
										   chained modes: previous block */
	unsigned long long block;           /* CTR: index of the next keystream block */
	unsigned char ks[AES_BLOCK_SIZE];   /* stream modes: current keystream block */
	unsigned int num;                   /* stream modes: bytes of ks already used (0..15) */
} wcr_mode_ctx;

static int ctr_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv) {
	int rc;

	if (!ctx || !key || (key_len != AES_128_BYTES && key_len != AES_192_BYTES &&
		key_len != AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (AES_set_encrypt_key(key, (int) (key_len * 8), &ctx->key) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	memcpy(ctx->iv, iv, AES_IV_LEN);

	rc = WCR_OK;

cleanup:	
	if (rc < 0) {
		wcr_secure_wipe(ctx, sizeof(*ctx));
	}

	return rc;
}

static void ctr_counter_at(const unsigned char iv[16], unsigned long long block,
	unsigned char out[16]) {
	unsigned int carry = 0;
	unsigned int sum;

	memcpy(out, iv, AES_BLOCK_SIZE);

	for (int i = AES_BLOCK_SIZE - 1;i >= 0;i--) {
		sum = (unsigned int) out[i] + (unsigned int) (block & 0xFF) + carry;
		out[i] = (unsigned char)(sum & 0xFF);
		carry = sum >> 8;
		block >>= 8;
	}

}

static int ctr_update(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;
	unsigned char counter[AES_BLOCK_SIZE];

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i++) {
		if (ctx->num == 0) {
			ctr_counter_at(ctx->iv, ctx->block, counter);
			AES_encrypt(counter, ctx->ks, &ctx->key);
			ctx->block++;
		}

		out[i] = in[i] ^ ctx->ks[ctx->num];
		ctx->num = (ctx->num + 1) % AES_BLOCK_SIZE;
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(counter, AES_BLOCK_SIZE);

	return rc;
}

static const char INFO_ENC_V1[] = "wrapcrypt file v1 enc";
static const char INFO_MAC_V1[] = "wrapcrypt file v1 mac";

/* Hash algorithms accepted for the file MAC and key derivation. */
static int mac_alg_allowed(wcr_hash_alg alg) {
	switch (alg) {
	case WCR_HASH_SHA256:
	case WCR_HASH_SHA384:
	case WCR_HASH_SHA512:
		return 1;
	default:
		return 0;
	}
}

static int derive_keys(wcr_hash_alg alg, const unsigned char* master, size_t master_len,
	const unsigned char salt[WCR_FILE_SALT_LEN], unsigned char k_enc[WCR_FILE_KEY_LEN],
	unsigned char k_mac[WCR_FILE_KEY_LEN]) {
	int rc;

	if (!master || (master_len != AES_128_BYTES &&
		master_len != AES_192_BYTES && master_len != AES_256_BYTES)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (!salt || !k_enc || !k_mac || !mac_alg_allowed(alg)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (wcr_hkdf(alg, salt, WCR_FILE_SALT_LEN, master, master_len,
		(const unsigned char*) INFO_ENC_V1, strlen(INFO_ENC_V1),
		k_enc, WCR_FILE_KEY_LEN) < 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (wcr_hkdf(alg, salt, WCR_FILE_SALT_LEN, master, master_len,
		(const unsigned char*) INFO_MAC_V1, strlen(INFO_MAC_V1),
		k_mac, WCR_FILE_KEY_LEN) < 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_secure_wipe(k_enc, WCR_FILE_KEY_LEN);
		wcr_secure_wipe(k_mac, WCR_FILE_KEY_LEN);
	}

	return rc;
}

/*
 * Serializes the file header to f and feeds the same bytes to mac, so the
 * header is always covered by the authentication tag.
 *
 * Layout (all multi-byte integers big-endian):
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
 *
 * The header is followed by the ciphertext and a tag of hash_size(mac_alg)
 * bytes. Values in header are not validated here: the caller must have
 * checked them. Returns WCR_OK, WCR_ERR_ARGS, WCR_ERR_IO or WCR_ERR_CRYPTO.
 */
static int write_header(FILE* f, HMAC_CTX* mac, const wcr_file_header *header) {
	int rc;
	unsigned char buffer[WCR_FILE_HEADER_MAX];
	size_t pos = 0;

	if (!f || !mac || !header) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memcpy(buffer + pos, WCR_FILE_MAGIC, WCR_FILE_MAGIC_LEN);
	pos += WCR_FILE_MAGIC_LEN;

	buffer[pos++] = WCR_FILE_VERSION;
	buffer[pos++] = (unsigned char)header->cipher;
	buffer[pos++] = (unsigned char)header->mode;
	buffer[pos++] = (unsigned char)header->mac_alg;
	buffer[pos++] = (unsigned char)header->key_type;

	if (header->key_type == WCR_KEY_TYPE_PASSWORD) {
		buffer[pos++] = (unsigned char)((header->iterations >> 24) & 0xFF);
		buffer[pos++] = (unsigned char)((header->iterations >> 16) & 0xFF);
		buffer[pos++] = (unsigned char)((header->iterations >> 8) & 0xFF);
		buffer[pos++] = (unsigned char)(header->iterations & 0xFF);
	}

	memcpy(buffer + pos, header->salt, WCR_FILE_SALT_LEN);
	pos += WCR_FILE_SALT_LEN;

	memcpy(buffer + pos, header->iv, AES_IV_LEN);
	pos += AES_IV_LEN;

	if (fwrite(buffer, sizeof(unsigned char), pos, f) != pos) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (HMAC_Update(mac, buffer, pos) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(buffer, WCR_FILE_HEADER_MAX);

	return rc;
}

