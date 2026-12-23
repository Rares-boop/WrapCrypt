#include <internal/pemutil.h>
#include <wrapcrypt/common.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <string.h>

#define PEM_ITERATIONS 600000
#define PEM_SALT_LEN   16
#define PEM_FILE_MAX   (64 * 1024)

int wcr_bio_from_file(FILE* f, BIO** out) {
	int rc;
	unsigned char chunk[1024];
	size_t bytes_read = 0, total = 0;
	BIO* bio = NULL;

	if (!f || !out) {
		return WCR_ERR_ARGS;
	}

	*out = NULL;

	bio = BIO_new(BIO_s_mem());
	if (!bio) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	while ((bytes_read = fread(chunk, 1, sizeof(chunk), f)) > 0) {
		total += bytes_read;
		if (total > PEM_FILE_MAX) {
			rc = WCR_ERR_FORMAT;
			goto cleanup;
		}

		if (BIO_write(bio, chunk, (int)bytes_read) != (int)bytes_read) {
			rc = WCR_ERR_MEMORY;
			goto cleanup;
		}
	}

	if (ferror(f)) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	*out = bio;
	bio = NULL;

	rc = WCR_OK;

cleanup:
	BIO_free(bio);
	wcr_secure_wipe(chunk, sizeof(chunk));

	return rc;
}

int wcr_bio_to_file(BIO* bio, FILE* f) {
	char* data = NULL;
	long len = 0;

	if (!bio || !f) {
		return WCR_ERR_ARGS;
	}

	len = BIO_get_mem_data(bio, &data);
	if (len <= 0 || !data) {
		return WCR_ERR_ARGS;
	}

	return fwrite(data, 1, (size_t)len, f) == (size_t)len ? WCR_OK : WCR_ERR_IO;
}

int wcr_write_private_pem(FILE* f, EVP_PKEY* pkey, const char* password) {
	int rc;
	size_t pass_len = 0;
	PKCS8_PRIV_KEY_INFO* p8inf = NULL;
	X509_SIG* p8 = NULL;
	BIO* bio = NULL;

	if (!f || !pkey || !password) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	pass_len = strlen(password);
	if (pass_len == 0 || pass_len > WCR_PEM_PASSWORD_MAX) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	p8inf = EVP_PKEY2PKCS8(pkey);
	if (!p8inf) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	/* -1: PBES2 with HMAC-SHA256; NULL salt: random */
	p8 = PKCS8_encrypt(-1, EVP_aes_256_cbc(), password, (int)pass_len,
		NULL, PEM_SALT_LEN, PEM_ITERATIONS, p8inf);
	if (!p8) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	bio = BIO_new(BIO_s_mem());
	if (!bio) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (PEM_write_bio_PKCS8(bio, p8) != 1) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = wcr_bio_to_file(bio, f);
	if (rc < 0) goto cleanup;

	rc = WCR_OK;

cleanup:
	BIO_free(bio);
	X509_SIG_free(p8);
	PKCS8_PRIV_KEY_INFO_free(p8inf);   /* wipes the key bytes */

	return rc;
}
