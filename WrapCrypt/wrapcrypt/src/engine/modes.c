/* AES modes for the engine: each mode transforms buffers chunk by chunk. */
#include <internal/engine_int.h>
#include <string.h>

static const wcr_mode_ops MODES[] = {
	[WCR_MODE_CTR] = { wcr_ctr_init, wcr_ctr_update, 0 },
};

const wcr_mode_ops* wcr_mode_get(wcr_aes_mode mode) {
	if ((size_t)mode >= sizeof(MODES) / sizeof(MODES[0]) || !MODES[mode].init) {
		return NULL;
	}
	return &MODES[mode];
}

/* ---- CTR ---- */

int wcr_ctr_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv) {
	int rc;

	if (!ctx || !key || (key_len != AES_128_BYTES && key_len != AES_192_BYTES &&
		key_len != AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (AES_set_encrypt_key(key, (int)(key_len * 8), &ctx->key) != 0) {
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

/* out = iv + block, as a 128-bit big-endian addition (wraps around). */
static void ctr_counter_at(const unsigned char iv[16], unsigned long long block,
	unsigned char out[16]) {
	unsigned int carry = 0;
	unsigned int sum;

	memcpy(out, iv, AES_BLOCK_SIZE);

	for (int i = AES_BLOCK_SIZE - 1;i >= 0;i--) {
		sum = (unsigned int)out[i] + (unsigned int)(block & 0xFF) + carry;
		out[i] = (unsigned char)(sum & 0xFF);
		carry = sum >> 8;
		block >>= 8;
	}

}

int wcr_ctr_update(wcr_mode_ctx* ctx, const unsigned char* in,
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

