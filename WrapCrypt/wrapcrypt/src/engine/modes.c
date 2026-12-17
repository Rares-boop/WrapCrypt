/* AES modes for the engine: each mode transforms buffers chunk by chunk. */
#include <internal/engine_int.h>
#include <string.h>

static const wcr_mode_ops MODES[] = {
	[WCR_MODE_CTR] = { wcr_ctr_init, wcr_ctr_update, wcr_ctr_update, 0 },
	[WCR_MODE_CBC] = { wcr_cbc_init, wcr_cbc_encrypt, wcr_cbc_decrypt, WCR_MODE_NEEDS_PADDING },
	[WCR_MODE_OFB] = { wcr_ofb_init, wcr_ofb_update, wcr_ofb_update, 0 },
	[WCR_MODE_CFB] = { wcr_cfb_init, wcr_cfb_encrypt, wcr_cfb_decrypt, 0 },
	[WCR_MODE_PCBC] = { wcr_pcbc_init, wcr_pcbc_encrypt, wcr_pcbc_decrypt, WCR_MODE_NEEDS_PADDING },
};

const wcr_mode_ops* wcr_mode_get(wcr_aes_mode mode) {
	if ((size_t)mode >= sizeof(MODES) / sizeof(MODES[0]) || !MODES[mode].init) {
		return NULL;
	}
	return &MODES[mode];
}

/* ---- CTR ---- */

int wcr_ctr_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc) {
	int rc;
	(void)enc;   /* CTR uses the encrypt key schedule in both directions */

	if (!ctx || !key || (key_len != WCR_AES_128_BYTES && key_len != WCR_AES_192_BYTES &&
		key_len != WCR_AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (AES_set_encrypt_key(key, (int)(key_len * 8), &ctx->key) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	memcpy(ctx->iv, iv, WCR_AES_IV_LEN);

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

/* ---- CBC ---- */

int wcr_cbc_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc) {
	int rc;

	if (!ctx || !key || (key_len != WCR_AES_128_BYTES && key_len != WCR_AES_192_BYTES &&
		key_len != WCR_AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (enc) {
		if (AES_set_encrypt_key(key, (int) (key_len * 8), &ctx->key) != 0) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}
	else {
		if (AES_set_decrypt_key(key, (int) (key_len * 8), &ctx->key) != 0) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}

	memcpy(ctx->iv, iv, WCR_AES_IV_LEN);

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_secure_wipe(ctx, sizeof(*ctx));
	}

	return rc;
}

int wcr_cbc_encrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;
	unsigned char tmp[AES_BLOCK_SIZE];

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (len % AES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i += AES_BLOCK_SIZE) {
		for (size_t k = 0;k < AES_BLOCK_SIZE;k++) {
			tmp[k] = in[i + k] ^ ctx->iv[k];
		}
		AES_encrypt(tmp, out + i, &ctx->key);
		memcpy(ctx->iv, out + i, AES_BLOCK_SIZE);
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(tmp, AES_BLOCK_SIZE);
	return rc;
}

int wcr_cbc_decrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;
	unsigned char ciphertext[AES_BLOCK_SIZE];
	unsigned char decrypted_state[AES_BLOCK_SIZE];

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (len % AES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i += AES_BLOCK_SIZE) {
		memcpy(ciphertext, in + i, AES_BLOCK_SIZE);
		AES_decrypt(in + i, decrypted_state, &ctx->key);
		for (size_t k = 0;k < AES_BLOCK_SIZE;k++) {
			out[i + k] = decrypted_state[k] ^ ctx->iv[k];
		}
		memcpy(ctx->iv, ciphertext, AES_BLOCK_SIZE);
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(ciphertext, AES_BLOCK_SIZE);
	wcr_secure_wipe(decrypted_state, AES_BLOCK_SIZE);

	return rc;
}

/* ---- OFB ---- */

int wcr_ofb_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc) {
	int rc;
	(void)enc;

	if (!ctx || !key || (key_len != WCR_AES_128_BYTES && key_len != WCR_AES_192_BYTES &&
		key_len != WCR_AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (AES_set_encrypt_key(key, (int)key_len * 8, &ctx->key) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	memcpy(ctx->iv, iv, WCR_AES_IV_LEN);

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_secure_wipe(ctx, sizeof(*ctx));
	}

	return rc;
}

int wcr_ofb_update(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i++) {
		if (ctx->num == 0) {
			AES_encrypt(ctx->iv, ctx->ks, &ctx->key);
			memcpy(ctx->iv, ctx->ks, AES_BLOCK_SIZE);
		}

		out[i] = in[i] ^ ctx->ks[ctx->num];
		ctx->num = (ctx->num + 1) % AES_BLOCK_SIZE;
	}

	rc = WCR_OK;

cleanup:
	return rc;
}

/* ---- CFB ---- */

int wcr_cfb_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc) {
	int rc;
	(void)enc;   /* CFB uses the encrypt key schedule in both directions */

	if (!ctx || !key || (key_len != WCR_AES_128_BYTES && key_len != WCR_AES_192_BYTES &&
		key_len != WCR_AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (AES_set_encrypt_key(key, (int)key_len * 8, &ctx->key) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	memcpy(ctx->iv, iv, WCR_AES_IV_LEN);

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_secure_wipe(ctx, sizeof(*ctx));
	}

	return rc;
}

int wcr_cfb_encrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i++) {
		if (ctx->num == 0) {
			AES_encrypt(ctx->iv, ctx->ks, &ctx->key);
		}

		out[i] = ctx->ks[ctx->num] ^ in[i];
		ctx->iv[ctx->num] = out[i];
		ctx->num = (ctx->num + 1) % AES_BLOCK_SIZE;
	}

	rc = WCR_OK;

cleanup:
	return rc;
}

int wcr_cfb_decrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;
	unsigned char c;
	
	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i++) {
		if (ctx->num == 0) {
			AES_encrypt(ctx->iv, ctx->ks, &ctx->key);
		}

		c = in[i];
		out[i] = in[i] ^ ctx->ks[ctx->num];
		ctx->iv[ctx->num] = c;
		ctx->num = (ctx->num + 1) % AES_BLOCK_SIZE;
	}

	rc = WCR_OK;

cleanup:
	return rc;
}

/* ---- PCBC ---- */

int wcr_pcbc_init(wcr_mode_ctx* ctx, const unsigned char* key, size_t key_len,
	const unsigned char* iv, int enc) {
	int rc;

	if (!ctx || !key || (key_len != WCR_AES_128_BYTES && key_len != WCR_AES_192_BYTES &&
		key_len != WCR_AES_256_BYTES) || !iv) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	memset(ctx, 0, sizeof(*ctx));

	if (enc) {
		if (AES_set_encrypt_key(key, (int)key_len * 8, &ctx->key) != 0) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}
	else {
		if (AES_set_decrypt_key(key, (int)key_len * 8, &ctx->key) != 0) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}

	memcpy(ctx->iv, iv, AES_BLOCK_SIZE);

	rc = WCR_OK;

cleanup:
	if (rc < 0) {
		wcr_secure_wipe(ctx, sizeof(*ctx));
	}

	return rc;
}

int wcr_pcbc_encrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;
	unsigned char tmp[AES_BLOCK_SIZE];
	unsigned char plaintext_block[AES_BLOCK_SIZE];

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (len % AES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i += AES_BLOCK_SIZE) {
		memcpy(plaintext_block, in + i, AES_BLOCK_SIZE);
		for (size_t k = 0;k < AES_BLOCK_SIZE;k++) {
			tmp[k] = plaintext_block[k] ^ ctx->iv[k];
		}

		AES_encrypt(tmp, out + i, &ctx->key);
		for (size_t k = 0;k < AES_BLOCK_SIZE;k++) {
			ctx->iv[k] = out[i + k] ^ plaintext_block[k];
		}
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(tmp, AES_BLOCK_SIZE);
	wcr_secure_wipe(plaintext_block, AES_BLOCK_SIZE);

	return rc;
}

int wcr_pcbc_decrypt(wcr_mode_ctx* ctx, const unsigned char* in,
	unsigned char* out, size_t len) {
	int rc;
	unsigned char tmp[AES_BLOCK_SIZE];
	unsigned char ciphertext_block[AES_BLOCK_SIZE];

	if (!ctx || ((!in || !out) && len > 0)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (len % AES_BLOCK_SIZE != 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	for (size_t i = 0;i < len;i += AES_BLOCK_SIZE) {
		memcpy(ciphertext_block, in + i, AES_BLOCK_SIZE);
		AES_decrypt(in + i, tmp, &ctx->key);
		for (size_t k = 0;k < AES_BLOCK_SIZE;k++) {
			out[i + k] = ctx->iv[k] ^ tmp[k];
			ctx->iv[k] = ciphertext_block[k] ^ out[i + k];
		}
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(tmp, AES_BLOCK_SIZE);
	wcr_secure_wipe(ciphertext_block, AES_BLOCK_SIZE);

	return rc;
}

