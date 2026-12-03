#include <wrapcrypt/hash.h>
#include <internal/hashutil.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <limits.h>

#define CHUNK_SIZE (64 * 1024) /* 64kb buffer for file read */

const EVP_MD* wcr_md_for(wcr_hash_alg alg) {
	switch (alg) {
	case WCR_HASH_MD5: return EVP_md5();
	case WCR_HASH_SHA1: return EVP_sha1();
	case WCR_HASH_SHA256: return EVP_sha256();
	case WCR_HASH_SHA384: return EVP_sha384();
	case WCR_HASH_SHA512: return EVP_sha512();
	default: return NULL;
	}
}

size_t hash_size(wcr_hash_alg alg) {
	const EVP_MD* md = wcr_md_for(alg);
	if (md == NULL) {
		return 0;
	}

	return (size_t)EVP_MD_size(md);
}

int hash_buffer(wcr_hash_alg alg, const unsigned char* data, size_t len,
	unsigned char* out) {
	int rc = -1;
	EVP_MD_CTX* ctx = NULL;
	const EVP_MD* md = NULL;

	if (!out || (!data && len > 0)) {
		fprintf(stderr, "Invalid arguments for buffer hash\n");
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		fprintf(stderr, "MD for buffer hash could not be initialized\n");
		goto cleanup;
	}

	ctx = EVP_MD_CTX_new();
	if (!ctx) {
		fprintf(stderr, "CTX for buffer hash could not be initialized\n");
		goto cleanup;
	}

	if (EVP_DigestInit_ex(ctx, md, NULL) != 1) {
		fprintf(stderr, "MD init failed\n");
		goto cleanup;
	}

	if (len > 0 && EVP_DigestUpdate(ctx, data, len) != 1) {
		fprintf(stderr, "MD update failed\n");
		goto cleanup;
	}

	if (EVP_DigestFinal_ex(ctx, out, NULL) != 1) {
		fprintf(stderr, "MD final failed\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	EVP_MD_CTX_free(ctx);
	return rc;
}

int hash_file(wcr_hash_alg alg, const char* path, unsigned char* out) {
	int rc = -1;
	const EVP_MD* md = NULL;
	EVP_MD_CTX* ctx = NULL;
	unsigned char buffer[CHUNK_SIZE];
	size_t bytes_read = 0;
	FILE* f = NULL;

	if (!path || !out) {
		fprintf(stderr, "Invalid arguments for hash file\n");
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		fprintf(stderr, "MD for file could not be initialized\n");
		goto cleanup;
	}

	ctx = EVP_MD_CTX_new();
	if (!ctx) {
		fprintf(stderr, "CTX could not be initialized\n");
		goto cleanup;
	}

	if (EVP_DigestInit_ex(ctx, md, NULL) != 1) {
		fprintf(stderr, "MD init failed\n");
		goto cleanup;
	}

	f = fopen(path, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(f, NULL, _IONBF, 0) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	while ((bytes_read = fread(buffer, sizeof(unsigned char), 
		CHUNK_SIZE, f)) > 0) {
		if (EVP_DigestUpdate(ctx, buffer, bytes_read) != 1) {
			fprintf(stderr, "MD update failed\n");
			goto cleanup;
		}
	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on hash file\n");
		goto cleanup;
	}

	if (EVP_DigestFinal_ex(ctx, out, NULL) != 1) {
		fprintf(stderr, "MD final failed\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	EVP_MD_CTX_free(ctx);

	if (f) {
		fclose(f);
		f = NULL;
	}

	wcr_secure_wipe(buffer, sizeof(buffer));

	return rc;
}

int hmac(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
	const unsigned char* data, size_t len, unsigned char* out) {
	int rc = -1;
	const EVP_MD* md = NULL;
	HMAC_CTX* ctx = NULL;

	if (!key || key_len == 0 || (!data && len > 0) ||
		!out || key_len > INT_MAX) {
		fprintf(stderr, "Invalid arguments for HMAC\n");
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		fprintf(stderr, "MD for mac could not be initialized\n");
		goto cleanup;
	}

	ctx = HMAC_CTX_new();
	if (!ctx) {
		fprintf(stderr, "CTX could not be initialized\n");
		goto cleanup;
	}

	if (HMAC_Init_ex(ctx, key, (int) key_len, md, NULL) != 1) {
		fprintf(stderr, "HMAC init failed\n");
		goto cleanup;
	}

	if (len > 0 && HMAC_Update(ctx, data, len) != 1) {
		fprintf(stderr, "HMAC update failed\n");
		goto cleanup;
	}

	if (HMAC_Final(ctx, out, NULL) != 1) {
		fprintf(stderr, "HMAC final failed\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	HMAC_CTX_free(ctx);
	return rc;
}

int hmac_file(wcr_hash_alg alg, const unsigned char* key, size_t key_len,
	const char* path, unsigned char* out) {
	int rc = -1;
	const EVP_MD* md = NULL;
	FILE* f = NULL;
	unsigned char buffer[CHUNK_SIZE];
	HMAC_CTX* ctx = NULL;
	size_t bytes_read = 0;

	if (!key || key_len == 0 || key_len > INT_MAX || !path || !out) {
		fprintf(stderr, "Invalid arguments for HMAC file\n");
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		fprintf(stderr, "MD for file could not be initialized\n");
		goto cleanup;
	}

	ctx = HMAC_CTX_new();
	if (!ctx) {
		fprintf(stderr, "CTX could not be initialized\n");
		goto cleanup;
	}

	if (HMAC_Init_ex(ctx, key, (int) key_len, md, NULL) != 1) {
		fprintf(stderr, "HMAC init failed\n");
		goto cleanup;
	}

	f = fopen(path, "rb");
	if (!f) {
		fprintf(stderr, "File input could not be opened\n");
		goto cleanup;
	}
	if (setvbuf(f, NULL, _IONBF, 0) != 0) {
		fprintf(stderr, "IO buffer not set\n");
		goto cleanup;
	}

	while ((bytes_read = fread(buffer, sizeof(unsigned char),
		CHUNK_SIZE, f)) > 0) {
		if (HMAC_Update(ctx, buffer, bytes_read) != 1) {
			fprintf(stderr, "HMAC update failed\n");
			goto cleanup;
		}
	}

	if (ferror(f)) {
		fprintf(stderr, "Read error on hmac file\n");
		goto cleanup;
	}

	if (HMAC_Final(ctx, out, NULL) != 1) {
		fprintf(stderr, "HMAC final failed\n");
		goto cleanup;
	}

	rc = 0;

cleanup:
	HMAC_CTX_free(ctx);

	if (f) {
		fclose(f);
		f = NULL;
	}

	wcr_secure_wipe(buffer, sizeof(buffer));

	return rc;
}

