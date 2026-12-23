#include <internal/pemutil.h>
#include <wrapcrypt/common.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <string.h>

#define PEM_ITERATIONS 600000
#define PEM_SALT_LEN   16

int wcr_write_private_pem(FILE* f, EVP_PKEY* pkey, const char* password) {
	int rc;
	size_t pass_len = 0;
	PKCS8_PRIV_KEY_INFO* p8inf = NULL;
	X509_SIG* p8 = NULL;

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

	if (PEM_write_PKCS8(f, p8) != 1) {
		rc = WCR_ERR_IO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	X509_SIG_free(p8);
	PKCS8_PRIV_KEY_INFO_free(p8inf);   /* wipes the key bytes */

	return rc;
}
