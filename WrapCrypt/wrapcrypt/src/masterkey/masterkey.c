#include <wrapcrypt/masterkey.h>
#include <wrapcrypt/kdf.h>
#include <internal/fsutil.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <openssl/aes.h>
#include <openssl/rand.h>

#define MK_SALT_LEN      16
#define MK_ITERATIONS    600000	/* used when saving */
/* Accepted range when loading. The lower bound rejects files with a weak KDF,
   the upper bound stops a modified file from forcing billions of iterations. */
#define MK_MIN_ITERATIONS  100000
#define MK_MAX_ITERATIONS  10000000
#define MK_MAGIC         "WCRK"
#define MK_MAGIC_LEN 4
#define MK_VERSION       1
#define MK_WRAP_OVERHEAD 8       /* AES key wrap adds 8 bytes */

int wcr_master_key_save(const char* dir, const char* name, const char* password,
	const unsigned char* master_key, size_t key_len) {
	int rc;
	char* key_path = NULL;
	/* kek key has 256 bits in size to cover all posible AES key scenarios */
	unsigned char kek[WCR_AES_256_BYTES];
	unsigned char salt[MK_SALT_LEN];
	AES_KEY kek_key;
	unsigned char wrapped_key[WCR_AES_256_BYTES + MK_WRAP_OVERHEAD];
	FILE* fmaster = NULL;
	unsigned char version = MK_VERSION;
	unsigned char klen = (unsigned char)key_len;
	unsigned char iter_be[4];

	iter_be[0] = (MK_ITERATIONS >> 24) & 0xFF;
	iter_be[1] = (MK_ITERATIONS >> 16) & 0xFF;
	iter_be[2] = (MK_ITERATIONS >> 8) & 0XFF;
	iter_be[3] = MK_ITERATIONS & 0xFF;


	if (!dir || !name || !password || password[0] == '\0' || !master_key || (key_len != WCR_AES_128_BYTES &&
		key_len != WCR_AES_192_BYTES && key_len != WCR_AES_256_BYTES) ||
		!wcr_valid_name(name)) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	rc = wcr_init_folder(dir);
	if (rc < 0) goto cleanup;

	key_path = wcr_join_path(dir, name);
	if (!key_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (RAND_bytes(salt, MK_SALT_LEN) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = wcr_pbkdf2(WCR_HASH_SHA256, password, strlen(password), salt,
		MK_SALT_LEN, MK_ITERATIONS, kek, WCR_AES_256_BYTES);
	if (rc < 0) goto cleanup;

	if (AES_set_encrypt_key(kek, WCR_AES_256_BYTES * 8, &kek_key) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (AES_wrap_key(&kek_key, NULL, wrapped_key, master_key, (unsigned int)key_len)
		!= (int)(key_len + MK_WRAP_OVERHEAD)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	fmaster = fopen(key_path, "wbx");
	if (!fmaster) {
		rc = (errno == EEXIST) ? WCR_ERR_EXISTS : WCR_ERR_IO;
		goto cleanup;
	}

	if (fwrite(MK_MAGIC, sizeof(unsigned char), MK_MAGIC_LEN, fmaster)
		!= MK_MAGIC_LEN) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fwrite(&version, sizeof(unsigned char), 1, fmaster) != 1) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fwrite(iter_be, sizeof(unsigned char), sizeof(iter_be), fmaster)
		!= sizeof(iter_be)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fwrite(salt, sizeof(unsigned char), MK_SALT_LEN, fmaster) != MK_SALT_LEN) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fwrite(&klen, sizeof(unsigned char), 1, fmaster) != 1) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	if (fwrite(wrapped_key, sizeof(unsigned char), (key_len + MK_WRAP_OVERHEAD), fmaster)
		!= (key_len + MK_WRAP_OVERHEAD)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = wcr_flush_to_disk(fmaster);
	if (rc < 0) goto cleanup;

	rc = WCR_OK;

cleanup:

	wcr_secure_wipe(kek, sizeof(kek));
	wcr_secure_wipe(&kek_key, sizeof(AES_KEY));

	if (fmaster) {
		if (fclose(fmaster) != 0 && rc == WCR_OK) {
			rc = WCR_ERR_IO;
		}
		fmaster = NULL;

		if (rc != WCR_OK) remove(key_path);
	}

	if (key_path) {
		free(key_path);
		key_path = NULL;
	}

	return rc;
}

int wcr_master_key_load(const char* dir, const char* name, const char* password,
	unsigned char* master_key_out, size_t key_len) {
	int rc;
	char* key_path = NULL;
	FILE* fmaster = NULL;
	unsigned char buffer[WCR_AES_256_BYTES + MK_WRAP_OVERHEAD];
	unsigned char salt[MK_SALT_LEN];
	unsigned int iterations;
	unsigned char kek[WCR_AES_256_BYTES];
	int wipe_out = 0;
	AES_KEY kek_key;

	if (!dir || !name || !wcr_valid_name(name) || !password ||
		!master_key_out || ((key_len != WCR_AES_128_BYTES &&
			key_len != WCR_AES_192_BYTES && key_len != WCR_AES_256_BYTES))) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	wipe_out = 1;

	key_path = wcr_join_path(dir, name);
	if (!key_path) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	fmaster = fopen(key_path, "rb");
	if (!fmaster) {
		rc = (errno == ENOENT) ? WCR_ERR_NOT_FOUND : WCR_ERR_IO;
		goto cleanup;
	}

	if (fread(buffer, sizeof(unsigned char), MK_MAGIC_LEN, fmaster) != MK_MAGIC_LEN) {
		rc = ferror(fmaster) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (memcmp(MK_MAGIC, buffer, MK_MAGIC_LEN) != 0) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (fread(buffer, sizeof(unsigned char), 1, fmaster) != 1) {
		rc = ferror(fmaster) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (buffer[0] != MK_VERSION) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (fread(buffer, sizeof(unsigned char), 4, fmaster) != 4) {
		rc = ferror(fmaster) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	iterations = ((unsigned int)buffer[0] << 24) | ((unsigned int)buffer[1] << 16) |
		((unsigned int)buffer[2] << 8) | (unsigned int)buffer[3];

	if (iterations < MK_MIN_ITERATIONS || iterations > MK_MAX_ITERATIONS) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (fread(salt, sizeof(unsigned char), MK_SALT_LEN, fmaster) != MK_SALT_LEN) {
		rc = ferror(fmaster) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (fread(buffer, sizeof(unsigned char), 1, fmaster) != 1) {
		rc = ferror(fmaster) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (buffer[0] != (unsigned char)key_len) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (fread(buffer, sizeof(unsigned char), key_len + MK_WRAP_OVERHEAD, fmaster) !=
		key_len + MK_WRAP_OVERHEAD) {
		rc = ferror(fmaster) ? WCR_ERR_IO : WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (fgetc(fmaster) != EOF) {
		rc = WCR_ERR_FORMAT;
		goto cleanup;
	}

	if (ferror(fmaster)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = wcr_pbkdf2(WCR_HASH_SHA256, password, strlen(password), salt,
		MK_SALT_LEN, iterations, kek, WCR_AES_256_BYTES);
	if (rc < 0) goto cleanup;

	if (AES_set_decrypt_key(kek, WCR_AES_256_BYTES * 8, &kek_key) != 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (AES_unwrap_key(&kek_key, NULL, master_key_out, buffer,
		(unsigned int)key_len + MK_WRAP_OVERHEAD) != (int)key_len) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	if (fmaster) {
		fclose(fmaster);
		fmaster = NULL;
	}

	if (key_path) {
		free(key_path);
		key_path = NULL;
	}

	wcr_secure_wipe(kek, WCR_AES_256_BYTES);
	wcr_secure_wipe(&kek_key, sizeof(AES_KEY));

	if (rc < 0 && wipe_out) {
		wcr_secure_wipe(master_key_out, key_len);
	}

	return rc;
}
