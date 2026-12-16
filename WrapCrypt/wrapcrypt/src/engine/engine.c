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

static int validate_opts(const wcr_file_opts* opts, wcr_key_type key_type) {
	int rc;

	if (!opts || opts->size != sizeof(wcr_file_opts)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (!wcr_cipher_allowed(opts->cipher) || wcr_mode_get(opts->mode) == NULL ||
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

/* Appends PKCS#7 padding to buf[0..len). buf must have room for len + 16.
   Returns the number of bytes added (1..16). */
static size_t pad_pkcs7(unsigned char* buf, size_t len) {
	unsigned char pad = AES_BLOCK_SIZE - (len % AES_BLOCK_SIZE);

	if (!buf) {
		return 0;
	}

	memset(buf + len, pad, pad);

	return pad;
}

static int unpad_pkcs7(const unsigned char* buf, size_t len, size_t* out_len) {
	unsigned char pad;

	if (!buf || !out_len || len == 0 || len % AES_BLOCK_SIZE != 0) {
		return WCR_ERR_FORMAT;
	}

	pad = buf[len - 1];
	if (pad < 1 || pad > AES_BLOCK_SIZE) {
		return WCR_ERR_FORMAT;
	}

	for (size_t i = len - pad;i < len;i++) {
		if (buf[i] != pad) {
			return WCR_ERR_FORMAT;
		}
	}

	*out_len = len - pad;

	return WCR_OK;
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
	unsigned char buffer[WCR_FILE_CHUNK_SIZE + AES_BLOCK_SIZE];
	int last = 0;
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

	if (ops->init(&ctx, k_enc, WCR_FILE_KEY_LEN, h->iv, 1) != WCR_OK) {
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

	for (;;) {
		bytes_read = fread(buffer, sizeof(unsigned char), WCR_FILE_CHUNK_SIZE, f);

		if (ferror(f)) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}

		last = (bytes_read < WCR_FILE_CHUNK_SIZE);

		if (last && (ops->flags & WCR_MODE_NEEDS_PADDING)) {
			bytes_read += pad_pkcs7(buffer, bytes_read);
		}

		if (bytes_read > 0) {
			if (ops->encrypt(&ctx, buffer, buffer, bytes_read) != WCR_OK) {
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

		if (last) {
			break;
		}

	}

	if (HMAC_Final(mac, tag, NULL) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (fwrite(tag, sizeof(unsigned char), wcr_hash_size(h->mac_alg), fenc) 
		!= wcr_hash_size(h->mac_alg)) {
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
	wcr_secure_wipe(buffer, WCR_FILE_CHUNK_SIZE + AES_BLOCK_SIZE);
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

/* Resolves opts (NULL = defaults), validates them and fills h with fresh salt and IV. */
static int prepare_header(const wcr_file_opts* opts, wcr_key_type key_type, wcr_file_header* h) {
	int rc;
	wcr_file_opts defaults;
	const wcr_file_opts* o = opts;

	if (!h) {
		return WCR_ERR_ARGS;
	}

	if (!opts) {
		wcr_file_opts_init(&defaults);
		o = &defaults;
	}

	rc = validate_opts(o, key_type);
	if (rc < 0) {
		return rc;
	}

	h->cipher = o->cipher;
	h->mode = o->mode;
	h->mac_alg = o->mac_alg;
	h->key_type = key_type;
	h->iterations = (key_type == WCR_KEY_TYPE_PASSWORD) ? o->iterations : 0;

	if (RAND_bytes(h->salt, WCR_FILE_SALT_LEN) != 1) {
		return WCR_ERR_CRYPTO;
	}

	if (RAND_bytes(h->iv, AES_IV_LEN) != 1) {
		return WCR_ERR_CRYPTO;
	}

	return WCR_OK;

}

int wcr_encrypt_file(const wcr_file_opts* opts,
	const unsigned char* key, size_t key_len,
	const char* in_path, const char* out_path) {
	int rc;
	wcr_file_header h;

	if (!key || (key_len != AES_128_BYTES && key_len != AES_192_BYTES &&
		key_len != AES_256_BYTES) || !in_path || !out_path) {
		return WCR_ERR_ARGS;
	}

	rc = prepare_header(opts, WCR_KEY_TYPE_KEY, &h);
	if (rc < 0) {
		return rc;
	}

	return encrypt_core(&h, key, key_len, in_path, out_path);
}

int wcr_encrypt_file_password(const wcr_file_opts* opts,
	const char* password, const char* in_path, const char* out_path) {
	int rc;
	wcr_file_header h;
	unsigned char pkey[WCR_FILE_KEY_LEN];

	if (!password || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	rc = prepare_header(opts, WCR_KEY_TYPE_PASSWORD, &h);
	if (rc < 0) {
		goto cleanup;
	}

	rc = wcr_pbkdf2(h.mac_alg, password, strlen(password), h.salt,
		WCR_FILE_SALT_LEN, h.iterations, pkey, WCR_FILE_KEY_LEN);
	if (rc < 0) {
		goto cleanup;
	}

	rc = encrypt_core(&h, pkey, WCR_FILE_KEY_LEN, in_path, out_path);

cleanup:
	wcr_secure_wipe(pkey, WCR_FILE_KEY_LEN);
	return rc;
}

static int decrypt_core(FILE* fin, const wcr_file_header* h,
	const unsigned char* raw, size_t raw_len,
	const unsigned char* key, size_t key_len, const char* out_path) {
	int rc;
	unsigned char k_enc[WCR_FILE_KEY_LEN];
	unsigned char k_mac[WCR_FILE_KEY_LEN];
	wcr_mode_ctx ctx;
	HMAC_CTX* mac = NULL;
	unsigned char buffer[WCR_FILE_CHUNK_SIZE + WCR_FILE_TAG_MAX + 2 * AES_BLOCK_SIZE];
	unsigned char tag[WCR_FILE_TAG_MAX];
	size_t held = 0;
	size_t total = 0;
	size_t tag_len = 0; /* The tag length for the holdback */
	size_t keep = 0;
	size_t process = 0;
	size_t bytes_read = 0;
	size_t rem = 0;
	int padding = 0;
	FILE* fdec = NULL;
	char* tmp_path = NULL;
	const wcr_mode_ops* ops = NULL;
	int tmp_created = 0;
	FILE* probe = NULL;

	memset(&ctx, 0, sizeof(ctx));

	if (!fin || !h || !raw || raw_len == 0 ||
		!key || key_len == 0 || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	tag_len = wcr_hash_size(h->mac_alg);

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

	rc = wcr_derive_keys(h->mac_alg, key, key_len, h->salt, k_enc, k_mac);
	if (rc < 0) {
		goto cleanup;
	}

	rc = ops->init(&ctx, k_enc, WCR_FILE_KEY_LEN, h->iv, 0);
	if (rc < 0) {
		goto cleanup;
	}

	keep = tag_len + ((ops->flags & WCR_MODE_NEEDS_PADDING) ? AES_BLOCK_SIZE : 0);
	padding = (ops->flags & WCR_MODE_NEEDS_PADDING) != 0;

	if ((mac = HMAC_CTX_new()) == NULL) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (HMAC_Init_ex(mac, k_mac, WCR_FILE_KEY_LEN, wcr_md_for(h->mac_alg), NULL) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (HMAC_Update(mac, raw, raw_len) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	tmp_path = wcr_tmp_path(out_path);
	if (!tmp_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	fdec = fopen(tmp_path, "wbx");
	if (!fdec) {
		rc = WCR_ERR_EXISTS;
		goto cleanup;
	}

	tmp_created = 1;

	if (setvbuf(fdec, NULL, _IONBF, 0) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	while ((bytes_read = fread(buffer + held, sizeof(unsigned char),
		WCR_FILE_CHUNK_SIZE, fin)) > 0) {
		total = held + bytes_read;

		if (total > keep) {
			process = total - keep;

			if (padding) {
				process -= process % AES_BLOCK_SIZE;
			}

			if (process > 0) {
				if (HMAC_Update(mac, buffer, process) != 1) {
					rc = WCR_ERR_CRYPTO;
					goto cleanup;
				}

				rc = ops->decrypt(&ctx, buffer, buffer, process);
				if (rc < 0) {
					goto cleanup;
				}

				if (fwrite(buffer, sizeof(unsigned char), process, fdec) != process) {
					rc = WCR_ERR_IO;
					goto cleanup;
				}

				memmove(buffer, buffer + process, total - process);
			}
			held = total - process;
		}
		else {
			held = total;
		}

	}

	if (ferror(fin)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (held < tag_len) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}
	rem = held - tag_len;

	if (padding && (rem < 16 || rem % 16 != 0)) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (rem > 0 && HMAC_Update(mac, buffer, rem) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (HMAC_Final(mac, tag, NULL) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (CRYPTO_memcmp(tag, buffer + rem, tag_len) != 0) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	if (rem > 0) {
		rc = ops->decrypt(&ctx, buffer, buffer, rem);
		if (rc < 0) {
			goto cleanup;
		}
	}

	if (padding) {
		rc = unpad_pkcs7(buffer, rem, &rem);
		if (rc < 0) {
			goto cleanup;
		}
	}

	if (rem > 0) {
		if (fwrite(buffer, sizeof(unsigned char), rem, fdec) != rem) {
			rc = WCR_ERR_IO;
			goto cleanup;
		}
	}

	rc = wcr_flush_to_disk(fdec);
	if (rc < 0) {
		goto cleanup;
	}

	rc = wcr_commit_file(&fdec, tmp_path, out_path);
	if (rc < 0) {
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	wcr_secure_wipe(k_enc, WCR_FILE_KEY_LEN);
	wcr_secure_wipe(k_mac, WCR_FILE_KEY_LEN);

	wcr_secure_wipe(buffer, WCR_FILE_CHUNK_SIZE + WCR_FILE_TAG_MAX + 2 * AES_BLOCK_SIZE);
	wcr_secure_wipe(tag, WCR_FILE_TAG_MAX);
	
	wcr_secure_wipe(&ctx, sizeof(ctx));
	HMAC_CTX_free(mac);

	if (fdec) {
		fclose(fdec);
		fdec = NULL;
	}

	if (rc < 0 && tmp_created) {
		remove(tmp_path);
	}

	free(tmp_path);
	tmp_path = NULL;

	return rc;
}

/* Opens in_path (unbuffered) and reads its header. On success the caller owns *fin. */
static int open_encrypted(const char* in_path, FILE** fin,
	wcr_file_header* h, unsigned char raw[WCR_FILE_HEADER_MAX], size_t* raw_len) {
	int rc;

	if (!in_path || !fin || !h || !raw || !raw_len) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	*fin = fopen(in_path, "rb");
	if (!*fin) {
		rc = WCR_ERR_NOT_FOUND;
		goto cleanup;
	}

	if (setvbuf(*fin, NULL, _IONBF, 0) != 0) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = wcr_read_header(*fin, h, raw, raw_len);
	if (rc < 0) {
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:

	if (rc < 0 && fin && *fin) {
		fclose(*fin);
		*fin = NULL;
	}

	return rc;
}

int wcr_decrypt_file(const unsigned char* key, size_t key_len,
	const char* in_path, const char* out_path) {
	int rc;
	FILE* fin = NULL;
	wcr_file_header h;
	unsigned char raw[WCR_FILE_HEADER_MAX];
	size_t raw_len = 0;

	if (!key || (key_len != AES_128_BYTES && key_len != AES_192_BYTES &&
		key_len != AES_256_BYTES) || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	rc = open_encrypted(in_path, &fin, &h, raw, &raw_len);
	if (rc < 0) {
		goto cleanup;
	}

	if (h.key_type != WCR_KEY_TYPE_KEY) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	rc = decrypt_core(fin, &h, raw, raw_len, key, key_len, out_path);

cleanup:
	if (fin) {
		fclose(fin);
		fin = NULL;
	}

	return rc;
}

int wcr_decrypt_file_password(const char* password,
	const char* in_path, const char* out_path) {
	int rc;
	FILE* fin = NULL;
	wcr_file_header h;
	unsigned char pkey[WCR_FILE_KEY_LEN];
	unsigned char raw[WCR_FILE_HEADER_MAX];
	size_t raw_len = 0;

	if (!password || password[0] == '\0' || !in_path || !out_path) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	rc = open_encrypted(in_path, &fin, &h, raw, &raw_len);
	if (rc < 0) {
		goto cleanup;
	}

	if (h.key_type != WCR_KEY_TYPE_PASSWORD) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	rc = wcr_pbkdf2(h.mac_alg, password, strlen(password), h.salt, WCR_FILE_SALT_LEN,
		h.iterations, pkey, WCR_FILE_KEY_LEN);
	if (rc < 0) {
		goto cleanup;
	}

	rc = decrypt_core(fin, &h, raw, raw_len, pkey, WCR_FILE_KEY_LEN, out_path);

cleanup:
	wcr_secure_wipe(pkey, WCR_FILE_KEY_LEN);

	if (fin) {
		fclose(fin);
		fin = NULL;
	}

	return rc;
}


