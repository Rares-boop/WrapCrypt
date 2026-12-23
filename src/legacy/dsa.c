#include <wrapcrypt/legacy/dsa.h>
#include <wrapcrypt/hash.h>
#include <internal/hashutil.h>
#include <openssl/dsa.h>
#include <openssl/evp.h>
#include <stddef.h>

size_t wcr_dsa_size(const DSA* key) {
	const BIGNUM* p = NULL, * q = NULL, * g = NULL;

	if (!key) {
		return 0;
	}

	DSA_get0_pqg(key, &p, &q, &g);
	if (!p || !q || !g) {
		return 0;
	}

	return (size_t)DSA_size(key);
}

int wcr_dsa_sign(DSA* key, wcr_hash_alg alg, const unsigned char* data,
	size_t len, unsigned char* sig, size_t* sig_len) {
	int rc;
	EVP_PKEY* dsa_evp = NULL;
	EVP_PKEY_CTX* ctx = NULL;
	const EVP_MD* md = NULL;
	int wipe_out = 0;
	size_t sig_cap = 0;
	size_t max_sig = 0;
	size_t h_len = 0;

	if (!key || !data || !sig || !sig_len) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	max_sig = wcr_dsa_size(key);
	h_len = wcr_hash_size(alg);

	if (h_len == 0 || len != h_len || max_sig == 0 ||
		*sig_len < max_sig) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	sig_cap = *sig_len;
	wipe_out = 1;

	dsa_evp = EVP_PKEY_new();
	if (!dsa_evp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!EVP_PKEY_set1_DSA(dsa_evp, key)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	ctx = EVP_PKEY_CTX_new(dsa_evp, NULL);
	if (!ctx) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EVP_PKEY_sign_init(ctx) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_sign(ctx, sig, sig_len, data, len) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(dsa_evp);

	if (rc != WCR_OK && wipe_out) {
		wcr_secure_wipe(sig, sig_cap);
		*sig_len = 0;
	}

	return rc;
}

int wcr_dsa_verify(DSA* key, wcr_hash_alg alg, const unsigned char* data,
	size_t len, const unsigned char* sig, size_t sig_len) {
	int rc;
	int verify_rc;
	EVP_PKEY* dsa_evp = NULL;
	EVP_PKEY_CTX* ctx = NULL;
	const EVP_MD* md = NULL;
	size_t max_sig = 0;
	size_t h_len = 0;
	const BIGNUM* pub_key = NULL;

	if (!key || !data || !sig) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	max_sig = wcr_dsa_size(key);
	h_len = wcr_hash_size(alg);

	if (h_len == 0 || len != h_len || max_sig == 0) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	md = wcr_md_for(alg);
	if (!md) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	if (sig_len == 0 || sig_len > max_sig) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	DSA_get0_key(key, &pub_key, NULL);
	if (!pub_key) {
		rc = WCR_ERR_ARGS;
		goto cleanup;
	}

	dsa_evp = EVP_PKEY_new();
	if (!dsa_evp) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (!EVP_PKEY_set1_DSA(dsa_evp, key)) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	ctx = EVP_PKEY_CTX_new(dsa_evp, NULL);
	if (!ctx) {
		rc = WCR_ERR_MEMORY;
		goto cleanup;
	}

	if (EVP_PKEY_verify_init(ctx) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	if (EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0) {
		rc = WCR_ERR_CRYPTO;
		goto cleanup;
	}

	verify_rc = EVP_PKEY_verify(ctx, sig, sig_len, data, len);
	if (verify_rc <= 0) {
		rc = WCR_ERR_AUTH;
		goto cleanup;
	}

	rc = WCR_OK;

cleanup:
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(dsa_evp);

	return rc;
}
