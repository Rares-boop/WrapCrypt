#include <wrapcrypt/engine.h>
#include <wrapcrypt/aes.h>
#include <string.h>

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

