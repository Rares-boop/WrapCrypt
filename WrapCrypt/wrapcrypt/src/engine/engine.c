/*
 * Engine public API: wcr_file_opts_init, wcr_encrypt_file, wcr_decrypt_file
 * and the password variants. Builds on modes.c, keys.c and header.c.
 */
#include <internal/engine_int.h>
#include <wrapcrypt/kdf.h>
#include <internal/hashutil.h>
#include <internal/fsutil.h>
#include <openssl/rand.h>
#include <string.h>

 /* TODO: wcr_encrypt_file */

void wcr_file_opts_init(wcr_file_opts* opts) {
	if (!opts) {
		return;
	}

	memset(opts, 0, sizeof(*opts));

	opts->size = sizeof(wcr_file_opts);
	opts->cipher = WCR_CIPHER_AES;
	opts->mode = WCR_MODE_CTR;
	opts->mac_alg = WCR_FILE_DEFAULT_HASH;
	opts->iterations = WCR_FILE_DEFAULT_ITERATIONS;

}

static int cipher_allowed(wcr_cipher cipher) {
	switch (cipher) {
	case WCR_CIPHER_AES:
		return 1;
	default:
		return 0;
	}
}

static int validate_opts(const wcr_file_opts* opts, wcr_key_type key_type) {
	int rc;

	if (!opts || opts->size != sizeof(wcr_file_opts)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (!cipher_allowed(opts->cipher) || wcr_mode_get(opts->mode) == NULL ||
		!wcr_mac_alg_allowed(opts->mac_alg)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (key_type == WCR_KEY_TYPE_PASSWORD &&
		(opts->iterations < WCR_FILE_MIN_ITERATIONS || opts->iterations > WCR_FILE_MAX_ITERATIONS)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	return rc;
}

static int encrypt_core(const wcr_file_header* h, const unsigned char* key, size_t key_len,
	const char* in_path, const char* out_path) {
	int rc;
	unsigned char k_mac[WCR_FILE_KEY_LEN];
	unsigned char k_enc[WCR_FILE_KEY_LEN];
	wcr_mode_ctx ctx;
	HMAC_CTX* mac = NULL;
	const wcr_mode_ops* ops = NULL;
	FILE* f = NULL, * fenc = NULL;
	unsigned char buffer[WCR_FILE_CHUNK_SIZE];
	char* tmp_path = NULL;
	size_t bytes_read = 0;
	unsigned char tag[WCR_FILE_TAG_MAX];
	int tmp_created = 0;
	FILE* probe = NULL;

	memset(&ctx, 0, sizeof(ctx));

	if (!h || !key || key_len == 0 ||
		!in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	probe = fopen(out_path, "rb");
	if (probe) {
		fclose(probe);
		rc = WCR_ERR_EXISTS;
		goto cleanup;
	}

	if ((ops = wcr_mode_get(h->mode)) == NULL) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (wcr_derive_keys(h->mac_alg, key, key_len, h->salt, k_enc, k_mac) != WCR_OK) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (ops->init(&ctx, k_enc, WCR_FILE_KEY_LEN, h->iv) != WCR_OK) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if ((mac = HMAC_CTX_new()) == NULL) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (HMAC_Init_ex(mac, k_mac, WCR_FILE_KEY_LEN, wcr_md_for(h->mac_alg), NULL) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	f = fopen(in_path, "rb");
	if (!f) {
		rc = WCR_ERR_NOT_FOUND;
		goto cleanup;
	}
	if (setvbuf(f, NULL, _IONBF, 0) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	tmp_path = wcr_tmp_path(out_path);
	if (!tmp_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	fenc = fopen(tmp_path, "wbx");
	if (!fenc) {
		rc = WCR_ERR_EXISTS;
		goto cleanup;
	}
	tmp_created = 1;

	if (wcr_write_header(fenc, mac, h) != WCR_OK) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	while ((bytes_read = fread(buffer, sizeof(unsigned char),
		WCR_FILE_CHUNK_SIZE, f)) > 0) {
		if (ops->update(&ctx, buffer, buffer, bytes_read) != WCR_OK) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}

		if (fwrite(buffer, sizeof(unsigned char), bytes_read, fenc) != bytes_read) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		if (HMAC_Update(mac, buffer, bytes_read) != 1) {
			rc = WCR_ERR_CRYPTO;
			goto cleanup;
		}
	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (HMAC_Final(mac, tag, NULL) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(tag, sizeof(unsigned char), hash_size(h->mac_alg), fenc) 
		!= hash_size(h->mac_alg)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (wcr_flush_to_disk(fenc) != WCR_OK) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (wcr_commit_file(&fenc, tmp_path, out_path) != WCR_OK) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;
		 
cleanup:
	wcr_secure_wipe(k_enc, WCR_FILE_KEY_LEN);
	wcr_secure_wipe(k_mac, WCR_FILE_KEY_LEN);
	wcr_secure_wipe(tag, WCR_FILE_TAG_MAX);
	wcr_secure_wipe(buffer, WCR_FILE_CHUNK_SIZE);
	wcr_secure_wipe(&ctx, sizeof(ctx));
	HMAC_CTX_free(mac);

	if (f) {
		fclose(f);
		f = NULL;
	}

	if (fenc) {
		fclose(fenc);
		fenc = NULL;
	}
	if (rc < 0 && tmp_created) {
		remove(tmp_path);
	}

	if (tmp_path) {
		free(tmp_path);
		tmp_path = NULL;
	}

	return rc;
}


